package v1fence_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
)

// rpcReply is the decoded JSON-RPC response.
type rpcReply struct {
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int             `json:"code"`
		Message string          `json:"message"`
		Data    model.ErrorData `json:"data"`
	} `json:"error"`
	Meta struct {
		Replayed bool `json:"replayed"`
	} `json:"_meta"`
}

func (r rpcReply) code() string {
	if r.Error == nil {
		return ""
	}
	return string(r.Error.Data.Code)
}

// wireCall is one public request and its socket-observed response. It never
// contains bearer material: Credential is a label.
type wireCall struct {
	Method     string          `json:"method"`
	Credential string          `json:"credential"`
	Request    json.RawMessage `json:"request"`
	Status     int             `json:"status"`
	Header     http.Header     `json:"header"`
	Body       string          `json:"body"`
	BodySHA256 string          `json:"bodySha256"`
	Connection string          `json:"connection"`
	Started    time.Time       `json:"started"`
	Finished   time.Time       `json:"finished"`
	Reply      rpcReply        `json:"-"`
	// raw is the exact request bytes sent, kept for a classified resend
	// (setupCall); it is never written to evidence (Request is redacted).
	raw []byte
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// conn is one client transport with a single physical connection, so a test
// can tell responses on the same live connection from a fresh connection.
type conn struct {
	t       *testing.T
	base    string
	client  *http.Client
	mu      sync.Mutex
	local   string
	reqSeq  int
	journal *journal
}

// newConn returns a client with its own transport (no shared pool).
func newConn(t *testing.T, base string, journal *journal) *conn {
	t.Helper()
	transport := &http.Transport{
		Proxy:               nil,
		DialContext:         (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		MaxConnsPerHost:     1,
		MaxIdleConnsPerHost: 1,
		DisableCompression:  true,
		ForceAttemptHTTP2:   false,
	}
	c := &conn{t: t, base: base, client: &http.Client{Transport: transport, Timeout: 60 * time.Second}, journal: journal}
	t.Cleanup(transport.CloseIdleConnections)
	return c
}

func (c *conn) trace(ctx context.Context) context.Context {
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		c.mu.Lock()
		c.local = info.Conn.LocalAddr().String()
		c.mu.Unlock()
	}})
}

func (c *conn) localAddr() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.local
}

// call posts one JSON-RPC request with an optional idempotency key and
// returns the socket-observed response. It must run on the test goroutine;
// other goroutines use callE.
func (c *conn) call(token, label, method string, params map[string]any, meta map[string]any) wireCall {
	c.t.Helper()
	call, err := c.callE(token, label, method, params, meta)
	if err != nil {
		c.t.Fatalf("%s: %v", method, err)
	}
	return call
}

// callE is call without testing.T failure, safe on any goroutine.
func (c *conn) callE(token, label, method string, params map[string]any, meta map[string]any) (wireCall, error) {
	p := map[string]any{}
	for k, v := range params {
		p[k] = v
	}
	if len(meta) != 0 {
		p["_meta"] = meta
	}
	c.mu.Lock()
	c.reqSeq++
	id := c.reqSeq
	c.mu.Unlock()
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": p})
	if err != nil {
		return wireCall{}, err
	}
	return c.postE(token, label, method, httpjson.Path, body)
}

func (c *conn) post(token, label, method, path string, body []byte) wireCall {
	c.t.Helper()
	call, err := c.postE(token, label, method, path, body)
	if err != nil {
		c.t.Fatalf("%s: %v", method, err)
	}
	return call
}

func (c *conn) postE(token, label, method, path string, body []byte) (wireCall, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(c.trace(ctx), http.MethodPost, c.base+path, bytes.NewReader(body))
	if err != nil {
		return wireCall{}, err
	}
	req.Header.Set("Plug-RPC", "1")
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	call := wireCall{Method: method, Credential: label, Request: redactSecrets(body), Started: time.Now().UTC(), raw: append([]byte(nil), body...)}
	res, err := c.client.Do(req)
	if err != nil {
		return wireCall{}, err
	}
	raw, err := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if err != nil {
		return wireCall{}, fmt.Errorf("read: %w", err)
	}
	call.Finished = time.Now().UTC()
	call.Status, call.Header, call.Body, call.BodySHA256 = res.StatusCode, res.Header.Clone(), string(raw), digest(raw)
	call.Connection = c.localAddr()
	if len(raw) != 0 && json.Valid(raw) {
		_ = json.Unmarshal(raw, &call.Reply)
	}
	if c.journal != nil {
		c.journal.add(call)
	}
	return call, nil
}

// asyncCall is the outcome of a call made on another goroutine.
type asyncCall struct {
	call wireCall
	err  error
}

// goCall runs callE on a new goroutine and delivers its outcome.
func (c *conn) goCall(token, label, method string, params, meta map[string]any) <-chan asyncCall {
	out := make(chan asyncCall, 1)
	go func() {
		call, err := c.callE(token, label, method, params, meta)
		out <- asyncCall{call, err}
	}()
	return out
}

// await receives an async call's outcome on the test goroutine.
func await(t *testing.T, ch <-chan asyncCall) wireCall {
	t.Helper()
	select {
	case got := <-ch:
		if got.err != nil {
			t.Fatalf("async call: %v", got.err)
		}
		return got.call
	case <-time.After(90 * time.Second):
		t.Fatal("async call did not finish")
		return wireCall{}
	}
}

// get performs a plain GET (health).
func (c *conn) get(path string) (int, []byte) {
	c.t.Helper()
	res, err := c.client.Get(c.base + path)
	if err != nil {
		c.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		c.t.Fatal(err)
	}
	return res.StatusCode, raw
}

// journal accumulates wire calls for evidence.
type journal struct {
	mu    sync.Mutex
	calls []wireCall
}

func (j *journal) add(call wireCall) {
	j.mu.Lock()
	j.calls = append(j.calls, call)
	j.mu.Unlock()
}

func (j *journal) all() []wireCall {
	j.mu.Lock()
	defer j.mu.Unlock()
	return append([]wireCall(nil), j.calls...)
}

// watchStream is one NDJSON watch response read straight from its socket.
type watchStream struct {
	t          *testing.T
	Status     int
	Header     http.Header
	Connection string
	body       io.ReadCloser
	lines      chan watchFrame
	done       chan struct{}
	cancel     context.CancelFunc
}

// watchFrame is one frame as received: exact bytes including the newline.
type watchFrame struct {
	Bytes   []byte
	At      time.Time
	Err     error
	Closed  bool
	Partial bool
}

// stream opens POST /watch/v1 for a subscription on this connection.
func (c *conn) stream(token, subscription string) *watchStream {
	c.t.Helper()
	body, _ := json.Marshal(map[string]string{"subscriptionId": subscription})
	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(c.trace(ctx), http.MethodPost, c.base+"/watch/v1", bytes.NewReader(body))
	if err != nil {
		cancel()
		c.t.Fatal(err)
	}
	req.Header.Set("Plug-RPC", "1")
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{Transport: c.client.Transport}
	res, err := client.Do(req)
	if err != nil {
		cancel()
		c.t.Fatal(err)
	}
	s := &watchStream{t: c.t, Status: res.StatusCode, Header: res.Header.Clone(), Connection: c.localAddr(), body: res.Body, lines: make(chan watchFrame, 64), done: make(chan struct{}), cancel: cancel}
	go s.read()
	c.t.Cleanup(s.close)
	return s
}

func (s *watchStream) read() {
	defer close(s.done)
	reader := bufio.NewReader(s.body)
	for {
		line, err := reader.ReadBytes('\n')
		if len(line) != 0 {
			s.lines <- watchFrame{Bytes: line, At: time.Now().UTC(), Partial: line[len(line)-1] != '\n'}
		}
		if err != nil {
			closed := errors.Is(err, io.EOF)
			s.lines <- watchFrame{Err: err, Closed: closed, At: time.Now().UTC()}
			return
		}
	}
}

// next returns the next frame or the terminal read result within timeout.
func (s *watchStream) next(timeout time.Duration) (watchFrame, bool) {
	select {
	case frame := <-s.lines:
		return frame, true
	case <-time.After(timeout):
		return watchFrame{}, false
	}
}

func (s *watchStream) close() {
	s.cancel()
	_ = s.body.Close()
}

// subscription is the result of event.subscribe.
type subscription struct {
	ID     string `json:"subscriptionId"`
	Cursor string `json:"cursor"`
}

func decodeResult[T any](t *testing.T, call wireCall) T {
	t.Helper()
	var out T
	if call.Status != http.StatusOK || call.Reply.Error != nil || len(call.Reply.Result) == 0 {
		t.Fatalf("%s: want success, got HTTP %d %s", call.Method, call.Status, call.Body)
	}
	if err := json.Unmarshal(call.Reply.Result, &out); err != nil {
		t.Fatalf("%s: decode %s: %v", call.Method, call.Reply.Result, err)
	}
	return out
}

func refusedCall(t *testing.T, call wireCall, status int, code string) {
	t.Helper()
	if call.Status != status || call.Reply.Error == nil || call.Reply.code() != code || len(call.Reply.Result) != 0 {
		t.Fatalf("%s: want HTTP %d %s without result, got HTTP %d %s", call.Method, status, code, call.Status, call.Body)
	}
}

func idem(label string) string {
	sum := sha256.Sum256([]byte("v1fence-idempotency:" + label))
	return hex.EncodeToString(sum[:16])
}

func describe(call wireCall) string {
	return fmt.Sprintf("%s HTTP %d conn=%s body=%s", call.Method, call.Status, call.Connection, call.Body)
}

// runNonce makes status secrets unique per test binary run.
var runNonce = nonce()

// secret returns a high-entropy status secret for one stop request.
func secret(label string) string {
	sum := sha256.Sum256([]byte("v1fence-status-secret:" + runNonce + ":" + label))
	return hex.EncodeToString(sum[:])
}

// redactSecrets replaces every statusSecret value in a recorded request body
// with the SHA-256 of the original, so evidence never holds the secret.
func redactSecrets(body []byte) json.RawMessage {
	var value any
	if err := json.Unmarshal(body, &value); err != nil {
		return json.RawMessage(`"<unparsed request body sha256:` + digest(body) + `>"`)
	}
	var walk func(any) any
	walk = func(node any) any {
		switch typed := node.(type) {
		case map[string]any:
			for key, child := range typed {
				if text, ok := child.(string); ok && key == "statusSecret" {
					typed[key] = "<redacted sha256:" + digest([]byte(text)) + ">"
					continue
				}
				typed[key] = walk(child)
			}
		case []any:
			for i := range typed {
				typed[i] = walk(typed[i])
			}
		}
		return node
	}
	out, err := json.Marshal(walk(value))
	if err != nil {
		return json.RawMessage(`"<unencodable request body sha256:` + digest(body) + `>"`)
	}
	return out
}

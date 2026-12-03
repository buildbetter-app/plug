package authorityfloor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/publication"
)

func TestRequestsWithoutAValidCapabilityAreRefused(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := context.Background()
	wrongKey := f.newClient(ClientConfig{Keys: map[string][]byte{instA: capability("not-inst-a")}})
	_, err := wrongKey.OpenTerm(ctx, openRequest(instA, "open-1", 0))
	wantErr(t, err, ErrUnauthenticated)
	_, err = wrongKey.ReadCurrent(ctx, instA)
	wantErr(t, err, ErrUnauthenticated)
	noKey := f.newClient(ClientConfig{Keys: map[string][]byte{instB: capability(instB)}})
	_, err = noKey.OpenTerm(ctx, openRequest(instA, "open-1", 0))
	wantErr(t, err, ErrUnauthenticated)

	addr := f.service.Addr()
	body, err := json.Marshal(openRequest(instA, "open-1", 0))
	if err != nil {
		t.Fatal(err)
	}
	refused := []struct {
		name         string
		path         string
		installation string
		key          []byte
		mac          string
	}{
		{name: "missing MAC", path: PathOpen, installation: instA},
		{name: "MAC for another route", path: PathOpen, installation: instA, mac: RequestMAC(capability(instA), PathRead, body)},
		{name: "MAC over another body", path: PathOpen, installation: instA, mac: RequestMAC(capability(instA), PathOpen, append(body, ' '))},
		{name: "malformed MAC", path: PathOpen, installation: instA, mac: "zz"},
		{name: "another installation's key", path: PathOpen, installation: instB, key: capability(instB)},
		{name: "unknown installation", path: PathOpen, installation: "inst-c", key: capability("inst-c")},
		{name: "no installation", path: PathOpen, installation: "", key: capability(instA)},
	}
	for _, c := range refused {
		request, err := http.NewRequest(http.MethodPost, "http://"+addr+c.path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set(HeaderInstallation, c.installation)
		switch {
		case c.mac != "":
			request.Header.Set(HeaderMAC, c.mac)
		case c.key != nil:
			request.Header.Set(HeaderMAC, RequestMAC(c.key, c.path, body))
		}
		response, err := rawHTTP.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if response.StatusCode != http.StatusUnauthorized || string(raw) != `{"error":"unauthenticated"}` {
			t.Fatalf("%s: status %d %s", c.name, response.StatusCode, raw)
		}
	}
	if state := f.read(instA); state.Current.Term != 0 {
		t.Fatalf("an unauthenticated request opened a term: %+v", state.Current)
	}

	response, err := rawHTTP.Get("http://" + addr + PathRead)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET status %d", response.StatusCode)
	}
	if status, _ := rawPost(t, addr, "/authority-floor/v1/other", instA, capability(instA), []byte(`{}`)); status != http.StatusNotFound {
		t.Fatalf("unknown route status %d", status)
	}
}

func TestRefusalsKeepDistinctStatusesAndCodes(t *testing.T) {
	t.Parallel()
	statuses := map[int]bool{}
	codes := map[string]bool{}
	for _, refusal := range refusals {
		status, code := RefusalStatus(refusal.err)
		if status != refusal.status || code != refusal.code || statuses[status] || codes[code] {
			t.Fatalf("refusal %v maps to %d %q", refusal.err, status, code)
		}
		statuses[status], codes[code] = true, true
		if got := refusalFromResponse(status, []byte(`{"error":"`+code+`"}`)); got != refusal.err {
			t.Fatalf("client recovers %v for %q, want %v", got, code, refusal.err)
		}
	}
	if status, code := RefusalStatus(errors.New("disk failure")); status != http.StatusInternalServerError || code != CodeUnavailable {
		t.Fatalf("internal failure maps to %d %q", status, code)
	}
}

// tamperTransport rewrites successful JSON results before the client
// verifies them.
type tamperTransport struct {
	mu     sync.Mutex
	tamper func(path string, document map[string]any)
}

func (t *tamperTransport) set(tamper func(path string, document map[string]any)) {
	t.mu.Lock()
	t.tamper = tamper
	t.mu.Unlock()
}

func (t *tamperTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := http.DefaultTransport.RoundTrip(request)
	t.mu.Lock()
	tamper := t.tamper
	t.mu.Unlock()
	if err != nil || response.StatusCode != http.StatusOK || tamper == nil {
		return response, err
	}
	raw, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var document map[string]any
	if err := decoder.Decode(&document); err != nil {
		return nil, err
	}
	tamper(request.URL.Path, document)
	out, err := json.Marshal(document)
	if err != nil {
		return nil, err
	}
	response.Body = io.NopCloser(bytes.NewReader(out))
	response.ContentLength = int64(len(out))
	response.Header.Set("Content-Length", strconv.Itoa(len(out)))
	return response, nil
}

func flipHex(value string) string {
	if strings.HasSuffix(value, "0") {
		return value[:len(value)-1] + "1"
	}
	return value[:len(value)-1] + "0"
}

func flipField(document map[string]any, path ...string) {
	for _, key := range path[:len(path)-1] {
		document = document[key].(map[string]any)
	}
	last := path[len(path)-1]
	document[last] = flipHex(document[last].(string))
}

func TestClientDetectsTamperedResults(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := context.Background()
	transport := &tamperTransport{}
	tampered := f.newClient(ClientConfig{Transport: transport})
	wantTampered := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, ErrSignature) || !errors.Is(err, ErrUnavailable) {
			t.Fatalf("%s: %v, want %v wrapping %v", what, err, ErrSignature, ErrUnavailable)
		}
	}

	transport.set(func(_ string, d map[string]any) { flipField(d, "signature") })
	_, err := tampered.OpenTerm(ctx, openRequest(instA, "open-1", 0))
	wantTampered("open signature", err)
	// The open committed; the outcome was unknown to the caller, and an
	// untampered replay recovers the exact receipt.
	term := f.open(openRequest(instA, "open-1", 0))
	transport.set(func(_ string, d map[string]any) { d["owner"] = ownerB })
	_, err = tampered.OpenTerm(ctx, openRequest(instA, "open-1", 0))
	wantTampered("open field", err)

	m := newModel(instA)
	e1 := m.next(term.Term, 1, "key-1")
	transport.set(func(_ string, d map[string]any) { flipField(d, "signature") })
	_, err = tampered.AppendStop(ctx, appendRequest(instA, "append-1", ownerA, e1))
	wantTampered("append signature", err)
	transport.set(func(_ string, d map[string]any) { flipField(d, "root") })
	_, err = tampered.AppendStop(ctx, appendRequest(instA, "append-1", ownerA, e1))
	wantTampered("append root", err)
	f.appendEntry(appendRequest(instA, "append-1", ownerA, e1))
	m.add(e1)

	for name, tamper := range map[string]func(string, map[string]any){
		"state signature":   func(_ string, d map[string]any) { flipField(d, "signature") },
		"current signature": func(_ string, d map[string]any) { flipField(d, "current", "signature") },
		"current root":      func(_ string, d map[string]any) { flipField(d, "current", "root") },
		"entry key": func(_ string, d map[string]any) {
			d["entries"].([]any)[0].(map[string]any)["key"] = "key-other"
		},
		"dropped entry": func(_ string, d map[string]any) { d["entries"] = []any{} },
		"nonce":         func(_ string, d map[string]any) { flipField(d, "nonce") },
	} {
		transport.set(tamper)
		_, err := tampered.ReadCurrent(ctx, instA)
		wantTampered(name, err)
	}

	transport.set(func(_ string, d map[string]any) { flipField(d, "chain") })
	_, err = tampered.CloseTerm(ctx, m.closeRequest("close-1", ownerA, term.Term, 1))
	wantTampered("close chain", err)
	// The replayed seal's entry count is signed too.
	transport.set(func(_ string, d map[string]any) { d["entries"] = json.Number("2") })
	_, err = tampered.CloseTerm(ctx, m.closeRequest("close-1", ownerA, term.Term, 1))
	wantTampered("close entry count", err)

	// A verifier pinned to another key or registry identity accepts nothing.
	otherKey := f.newClient(ClientConfig{Verifier: testSigner("another key").Verifier()})
	_, err = otherKey.ReadCurrent(ctx, instA)
	wantTampered("another key", err)
	otherIdentity := f.signer.Verifier()
	otherIdentity.Registry = "another-registry"
	_, err = f.newClient(ClientConfig{Verifier: otherIdentity}).ReadCurrent(ctx, instA)
	wantTampered("another identity", err)
}

// replayTransport answers every read with one captured earlier response.
type replayTransport struct{ body []byte }

func (t *replayTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(bytes.NewReader(t.body)), ContentLength: int64(len(t.body)),
	}, nil
}

func TestClientRefusesAReplayedRead(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.open(openRequest(instA, "open-1", 0))
	captured := rawOK(t, f.service.Addr(), PathRead, instA, ReadRequest{Installation: instA, Nonce: strings.Repeat("0", 32)})
	var state State
	decodeInto(t, captured, &state)
	if err := f.signer.Verifier().State(state, lineageOf(instA)); err != nil {
		t.Fatalf("captured read does not verify: %v", err)
	}
	replaying := f.newClient(ClientConfig{Transport: &replayTransport{body: captured}})
	_, err := replaying.ReadCurrent(context.Background(), instA)
	if !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrSignature) {
		t.Fatalf("replayed signed read: %v, want a stale-read %v", err, ErrUnavailable)
	}
}

func TestUnreachableOrBrokenRegistryIsUnavailable(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	verifier := testSigner("default").Verifier()
	client := func(addr string, timeout time.Duration) *Client {
		t.Helper()
		c, err := NewClient(ClientConfig{Addr: addr, Keys: testCapabilities(), Verifier: verifier, Timeout: timeout})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	wantUnavailable := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrSignature) {
			t.Fatalf("%s: %v, want %v", what, err, ErrUnavailable)
		}
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := listener.Addr().String()
	_ = listener.Close()
	_, err = client(closed, 0).OpenTerm(ctx, openRequest(instA, "open-1", 0))
	wantUnavailable("closed port", err)

	f := newFixture(t)
	live := f.newClient(ClientConfig{})
	f.read(instA)
	f.stop()
	_, err = live.ReadCurrent(ctx, instA)
	wantUnavailable("stopped registry", err)

	responses := map[string]http.HandlerFunc{
		"internal error": func(w http.ResponseWriter, _ *http.Request) {
			writeCode(w, http.StatusInternalServerError, CodeUnavailable)
		},
		"code with the wrong status": func(w http.ResponseWriter, _ *http.Request) {
			writeCode(w, http.StatusInternalServerError, CodeTermOpen)
		},
		"unknown code": func(w http.ResponseWriter, _ *http.Request) { writeCode(w, http.StatusTeapot, "teapot") },
		"garbage":      func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("not json")) },
		"unknown field": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"term":1,"surprise":true}`))
		},
		"redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
		},
		// The handler drains the body so the server notices the client
		// leaving; the timer only bounds a broken run.
		"hang": func(_ http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
		},
	}
	for name, respond := range responses {
		server := httptest.NewServer(respond)
		started := time.Now()
		_, err := client(strings.TrimPrefix(server.URL, "http://"), 200*time.Millisecond).OpenTerm(ctx, openRequest(instA, "open-1", 0))
		elapsed := time.Since(started)
		server.CloseClientConnections()
		server.Close()
		wantUnavailable(name, err)
		if elapsed > 3*time.Second {
			t.Fatalf("%s: the call took %v", name, elapsed)
		}
	}
}

func TestClientTracesOneFloorEventPerCall(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := context.Background()
	mark := f.recorder.Mark()
	term := f.open(openRequest(instA, "open-1", 0))
	_, refused := f.client.OpenTerm(ctx, openRequest(instA, "open-2", 0))
	m := newModel(instA)
	e1 := m.next(term.Term, 1, "key-1")
	f.appendEntry(appendRequest(instA, "append-1", ownerA, e1))
	m.add(e1)
	f.read(instA)
	f.closeTerm(m.closeRequest("close-1", ownerA, term.Term, 1))
	_, local := f.client.ReadCurrent(ctx, "inst-without-key")

	events := f.recorder.Since(mark)
	want := []struct {
		kind, route, stream string
		term, sequence      uint64
		failed              bool
	}{
		{KindOpen, PathOpen, "open-1", 1, 0, false},
		{KindOpen, PathOpen, "open-2", 1, 0, true},
		{KindAppend, PathAppend, "append-1", 1, 1, false},
		{KindRead, PathRead, "", 1, 1, false},
		{KindClose, PathClose, "close-1", 1, 1, false},
		{KindRead, PathRead, "", 0, 0, true},
	}
	if len(events) != len(want) {
		t.Fatalf("%d floor events, want %d: %+v", len(events), len(want), events)
	}
	for i, event := range events {
		w := want[i]
		if event.Source != publication.SourceFloor || event.Kind != w.kind || event.Route != w.route || event.Stream != w.stream ||
			event.Term != w.term || event.Sequence != w.sequence || (event.Error != "") != w.failed || event.WaitNanos < 0 ||
			(i < 5 && event.WaitNanos == 0) {
			t.Fatalf("event %d %+v, want %+v", i, event, w)
		}
	}
	if !strings.Contains(events[1].Error, ErrTermOpen.Error()) || !errors.Is(refused, ErrTermOpen) {
		t.Fatalf("refused open traced %q (%v)", events[1].Error, refused)
	}
	wantErr(t, local, ErrUnauthenticated)
}

func TestClientAndServerStayOnLoopback(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	for _, address := range []string{"0.0.0.0:0", ":0", "localhost:0", "192.0.2.10:0", "[::]:0", "not-an-address"} {
		if service, err := Serve(f.registry, address, testCapabilities()); err == nil {
			_ = service.Close()
			t.Fatalf("served on %q", address)
		}
		if _, err := NewClient(ClientConfig{Addr: address, Keys: testCapabilities(), Verifier: f.signer.Verifier()}); err == nil {
			t.Fatalf("client accepted %q", address)
		}
	}
	if _, err := NewClient(ClientConfig{Addr: f.service.Addr(), Keys: testCapabilities()}); err == nil {
		t.Fatalf("client accepted a missing verifier")
	}
	if _, err := Serve(f.registry, "127.0.0.1:0", nil); err == nil {
		t.Fatalf("served without capability keys")
	}
	if _, err := Serve(f.registry, "127.0.0.1:0", map[string][]byte{instA: []byte("short")}); err == nil {
		t.Fatalf("served with a short capability key")
	}
	// IPv6 loopback is accepted; a host without IPv6 fails to bind, which is
	// not a loopback refusal.
	if listener, err := ListenLoopback("[::1]:0"); err == nil {
		_ = listener.Close()
	} else if strings.Contains(err.Error(), "loopback") {
		t.Fatalf("IPv6 loopback refused: %v", err)
	}
}

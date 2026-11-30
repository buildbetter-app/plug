package composition

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
)

func TestNodeNavigationRequiresLedgerDNSAndPublishedEpoch(t *testing.T) {
	const authority = "plug.example.com"
	active := false
	checks := 0
	h := nodeHTTP{authority: authority, enabled: func(context.Context) (bool, error) { checks++; return active, nil }, rpc: http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("navigation touched a node") })}
	goTo := func(path string) (bool, *httptest.ResponseRecorder) {
		r := httptest.NewRequest("GET", path, nil)
		w := httptest.NewRecorder()
		return h.serve(w, r), w
	}
	mux := http.NewServeMux()
	mux.Handle("/ui/", http.NotFoundHandler())
	for _, raw := range []string{"http://localhost/ui", "http://plug.example.com/ui", "https://foreign.example/ui"} {
		r := httptest.NewRequest(http.MethodGet, raw, nil)
		w := httptest.NewRecorder()
		if h.serve(w, r) {
			t.Fatalf("node route claimed the UI directory at %s", raw)
		}
		mux.ServeHTTP(w, r)
		if w.Code != http.StatusTemporaryRedirect || w.Header().Get("Location") != "/ui/" {
			t.Fatalf("UI redirect changed: %d %q", w.Code, w.Header().Get("Location"))
		}
	}
	for _, raw := range []string{"https://foreign.example/old", "http://plug.example.com/old", "https://foreign.example/a%2fb", "http://plug.example.com/a%2fb", "https://plug.example.com/../old"} {
		if served, w := goTo(raw); !served || w.Code != 404 || checks != 0 || w.Header().Get("Link") != "" {
			t.Fatalf("%s status=%d checks=%d", raw, w.Code, checks)
		}
	}
	for _, marked := range []bool{false, true} {
		active = marked
		for _, input := range []string{"old", "missing", "mcp", "ui"} {
			served, w := goTo("https://plug.example.com/" + input)
			if served || w.Body.Len() != 0 || len(w.Header()) != 0 || checks != 0 {
				t.Fatalf("browser navigation installed a node page for %s (marked=%t)", input, marked)
			}
		}
	}
	if _, err := ParseConfig([]byte("authority: Plug.example.com\n")); err == nil {
		t.Fatal("noncanonical configured authority")
	}
	cfg, err := ParseConfig([]byte("authority: plug.example.com\n"))
	if err != nil || cfg.Authority != authority {
		t.Fatal(cfg, err)
	}
}

func TestNodeHTTPSResolutionUsesTrustedProxyEffectiveAuthority(t *testing.T) {
	keys := authnapikey.New(authnapikey.Config{})
	key, err := keys.Issue(model.PrincipalRef{Kind: "user", ID: "user:node-reader"}, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	a, err := authn.New(authn.Config{Provider: keys, Transport: authn.TransportConfig{
		Mode: authn.TransportTrustedProxy, TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32"), netip.MustParsePrefix("192.0.2.0/24")},
	}})
	if err != nil {
		t.Fatal(err)
	}
	h := nodeHTTP{
		authority: "ledger.example",
		enabled:   func(context.Context) (bool, error) { return true, nil },
		rpc: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Exercise the same admission as the real RPC handler on the node route's clone.
			if _, err := a.AdmitHTTP(r); err != nil {
				t.Fatalf("node RPC admission: %v", err)
			}
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatal(err)
			}
			if r.Host != "ledger.example" || authn.EffectiveScheme(r) != "https" {
				t.Fatalf("node RPC lost effective request: host=%q scheme=%q", r.Host, authn.EffectiveScheme(r))
			}
			if r.URL.Path != httpjson.Path {
				t.Fatalf("RPC path=%q", r.URL.Path)
			}
			if strings.Contains(string(body), "node.resolve") {
				_, _ = w.Write([]byte(`{"result":{"id":"node-1"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"result":{"id":"node-1","name":"Ledger node"}}`))
		}),
	}
	// A real loopback listener attaches its local address to each request; a routed
	// backend listener, and a request built outside a listener, have none.
	loopbackListener := context.WithValue(t.Context(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 7788})
	for _, tc := range []struct {
		name, peer, scheme string
		loopback           bool
		want               int
	}{
		{"trusted HTTPS on a loopback listener", "127.0.0.1:4000", "https", true, http.StatusOK},
		{"untrusted HTTPS on a loopback listener", "127.0.0.2:4000", "https", true, http.StatusNotFound},
		{"trusted HTTP on a loopback listener", "127.0.0.1:4000", "http", true, http.StatusNotFound},
		{"trusted HTTPS, no loopback listener", "192.0.2.10:4000", "https", false, http.StatusOK},
		{"untrusted HTTPS, no loopback listener", "198.51.100.2:4000", "https", false, http.StatusNotFound},
	} {
		ctx := t.Context()
		if tc.loopback {
			ctx = loopbackListener
		}
		r := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://backend.invalid/active", nil)
		r.RemoteAddr = tc.peer
		r.Header.Set("Plug-RPC", "1")
		r.Header.Set("Accept", nodeMedia)
		r.Header.Set("Authorization", "Bearer "+key.Token)
		r.Header.Set("Origin", "https://ledger.example")
		r.Header.Set("Forwarded", "for=198.51.100.7;proto="+tc.scheme+";host=ledger.example")
		a.PrepareRequest(r)
		w := httptest.NewRecorder()
		if served := h.serve(w, r); !served || w.Code != tc.want {
			t.Fatalf("%s node request served=%t status=%d body=%q", tc.name, served, w.Code, w.Body.String())
		}
	}
}

func TestNodeHTTPSEncodedSlashSuggestsSlugOnlyAfterCutover(t *testing.T) {
	const authority = "plug.example.com"
	for _, tc := range []struct {
		name   string
		active bool
		err    error
	}{{"unmarked", false, nil}, {"marked", true, nil}} {
		t.Run(tc.name, func(t *testing.T) {
			h := nodeHTTP{
				authority: authority,
				enabled:   func(context.Context) (bool, error) { return tc.active, tc.err },
				rpc: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					t.Error("malformed link reached node lookup")
					http.NotFound(w, r)
				}),
			}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !h.serve(w, r) {
					t.Error("encoded slash reached another route")
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			var first string
			for _, path := range []string{"workflow:item%2Fab12", "absent%2fnode?rev=7", "%2f", "rpc%2fv1"} {
				for _, token := range []string{"", "reader", "denied"} {
					r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/"+path, nil)
					if err != nil {
						t.Fatal(err)
					}
					r.Host = authority
					if token == "" {
						r.Header.Set("Accept", "text/html")
					} else {
						r.Header.Set("Accept", nodeMedia)
						r.Header.Set("Plug-RPC", "1")
						r.Header.Set("Authorization", "Bearer "+token)
					}
					response, err := server.Client().Do(r)
					if err != nil {
						t.Fatal(err)
					}
					body, err := io.ReadAll(response.Body)
					response.Body.Close()
					if err != nil || response.Header.Get("Link") != "" || response.Header.Get("Location") != "" {
						t.Fatalf("%s: headers %v, err %v", path, response.Header, err)
					}
					if !tc.active {
						if response.StatusCode != http.StatusNotFound || string(body) != "404 page not found\n" {
							t.Fatalf("%s: %d %q", path, response.StatusCode, body)
						}
						continue
					}
					var data model.ErrorData
					if response.StatusCode != http.StatusBadRequest || response.Header.Get("Content-Type") != "application/json" ||
						response.Header.Get("Cache-Control") != "no-store" || json.Unmarshal(body, &data) != nil ||
						data.Code != model.CodeUnsupported || data.Retryable || !strings.Contains(data.Hint, "slug") || len(data.Details) != 0 {
						t.Fatalf("%s: %d %q", path, response.StatusCode, body)
					}
					if first == "" {
						first = string(body)
					} else if first != string(body) {
						t.Fatalf("%s: diagnostic varies by input or caller: %q", path, body)
					}
				}
			}
		})
	}
}

func TestNodeHTTPSResolutionHidesDeniedTombstoneAndPinsHistory(t *testing.T) {
	const ledger = "https://plug.example.com"
	h := nodeHTTP{authority: "plug.example.com", enabled: func(context.Context) (bool, error) { return true, nil }}
	var calls []string
	h.rpc = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/rpc/v1" || r.Method != "POST" || r.Host != "plug.example.com" || r.Header.Get("Plug-RPC") != "1" {
			t.Fatal("nonstandard transport", r)
		}
		var in struct {
			Method string
			Params struct {
				Value string
				ID    struct{ ID string }
				AsOf  *struct{ Revision int }
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			t.Fatal(err)
		}
		calls = append(calls, in.Method)
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(401)
			return
		}
		if in.Method == "node.resolve" {
			if in.Params.AsOf != nil && in.Params.AsOf.Revision == 7 || in.Params.Value == "active" {
				_, _ = w.Write([]byte(`{"result":{"id":"node-1"}}`))
			} else if r.Header.Get("Authorization") == "Bearer reader" && in.Params.Value == "old" {
				_, _ = w.Write([]byte(`{"error":{"data":{"code":"slug_retired","details":{"id":"node-1","canonicalURI":"plug://plug.example.com/node-1"}}}}`))
			} else if r.Header.Get("Authorization") == "Bearer reader" && in.Params.Value == "old-name" {
				_, _ = w.Write([]byte(`{"error":{"data":{"code":"slug_retired","details":{"id":"legacy/7","canonicalURI":"plug://plug.example.com/current-name"}}}}`))
			} else if r.Header.Get("Authorization") == "Bearer reader" && in.Params.Value == "cleared-name" {
				_, _ = w.Write([]byte(`{"error":{"data":{"code":"slug_retired","details":{"id":"legacy/7"}}}}`))
			} else {
				_, _ = w.Write([]byte(`{"error":{"data":{"code":"not_found"}}}`))
			}
			return
		}
		if in.Method != "bead.get" || in.Params.ID.ID != "node-1" {
			t.Fatal("did not fetch immutable ID", in)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"id": "node-1", "asOf": in.Params.AsOf}})
	})
	type testCase struct {
		path, token   string
		status, calls int
		canonical     string
	}
	for _, tc := range []testCase{
		{"old", "", 401, 1, ""}, {"old", "denied", 404, 1, ""}, {"missing", "reader", 404, 1, ""},
		{"old", "reader", 410, 1, ledger + "/node-1"}, {"active", "reader", 200, 2, ledger + "/node-1"},
		{"old?rev=7", "reader", 200, 2, ledger + "/node-1?rev=7"},
		{"old-name", "reader", 410, 1, ledger + "/current-name"}, {"old-name", "denied", 404, 1, ""},
		{"cleared-name", "reader", 410, 1, ""}, {"cleared-name", "denied", 404, 1, ""},
	} {
		calls = nil
		r := httptest.NewRequest("GET", ledger+"/"+tc.path, nil)
		r.Header.Set("Plug-RPC", "1")
		if tc.token != "" {
			r.Header.Set("Authorization", "Bearer "+tc.token)
		}
		w := httptest.NewRecorder()
		if !h.serve(w, r) || w.Code != tc.status || len(calls) != tc.calls {
			t.Fatalf("%s status=%d methods=%v", tc.path, w.Code, calls)
		}
		wantLink := ""
		if tc.canonical != "" {
			wantLink = "<" + tc.canonical + ">; rel=\"canonical\""
		}
		if w.Header().Get("Link") != wantLink || wantLink == "" && strings.Contains(w.Body.String(), "node-1") {
			t.Fatalf("%s canonical disclosure %v %q", tc.path, w.Header(), w.Body.String())
		}
		if tc.status == http.StatusGone {
			var tombstone map[string]string
			if json.Unmarshal(w.Body.Bytes(), &tombstone) != nil || tombstone["code"] != "slug_retired" || tombstone["canonical"] != tc.canonical {
				t.Fatalf("%s: malformed tombstone %s", tc.path, w.Body.String())
			}
			if _, present := tombstone["canonical"]; present != (tc.canonical != "") {
				t.Fatalf("%s: unexpected destination %s", tc.path, w.Body.String())
			}
		}
		if tc.status == http.StatusNotFound && w.Body.String() != "Not Found\n" {
			t.Fatalf("%s: denied lookup disclosed tombstone %s", tc.path, w.Body.String())
		}
		if strings.Contains(tc.path, "rev=") && !strings.Contains(w.Body.String(), `"Revision":7`) {
			t.Fatalf("pin dropped in content read: %s", w.Body.String())
		}
	}
}

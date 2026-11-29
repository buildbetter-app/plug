package composition

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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
	for _, raw := range []string{"https://foreign.example/old", "http://plug.example.com/old", "https://plug.example.com/%2f", "https://plug.example.com/../old"} {
		if served, w := goTo(raw); !served || w.Code != 404 || checks != 0 || w.Header().Get("Link") != "" {
			t.Fatalf("%s status=%d checks=%d", raw, w.Code, checks)
		}
	}
	if served, _ := goTo("https://plug.example.com/old"); served || checks != 1 {
		t.Fatal("unmarked route was published")
	}
	active = true
	for _, input := range []string{"old", "missing"} {
		served, w := goTo("https://plug.example.com/" + input)
		if !served || w.Code != 200 || w.Body.String() != nodePage || w.Header().Get("Link") != "" || w.Header().Get("Content-Security-Policy") == "" {
			t.Fatal("nonpublic data or missing page headers", input)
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
				_, _ = w.Write([]byte(`{"error":{"data":{"code":"slug_retired","details":{"id":"node-1"}}}}`))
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
		if strings.Contains(tc.path, "rev=") && !strings.Contains(w.Body.String(), `"Revision":7`) {
			t.Fatalf("pin dropped in content read: %s", w.Body.String())
		}
	}
}

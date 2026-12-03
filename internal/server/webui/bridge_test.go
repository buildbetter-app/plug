package webui_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/server/webui"
)

func pinFrameBundle(t *testing.T, bundle webui.FrameBundle) webui.FrameBundle {
	t.Helper()
	digest, err := webui.FrameBundleDigest(bundle.Assets)
	if err != nil {
		t.Fatal(err)
	}
	bundle.Digest = digest
	return bundle
}

func TestFrameDigestPinsCompleteInventoryBeforeAdmission(t *testing.T) {
	assets := map[string][]byte{"index.html": []byte(`<script src="./frame.js"></script>`), "frame.js": []byte(`globalThis.loaded = true;`)}
	bundle := pinFrameBundle(t, webui.FrameBundle{ID: "pinned", Assets: assets})
	if bundle.Digest != "48db5ce999f895f67ed7923ffd19f9120dd5d63ac606311cad8672d17ffcbe47" {
		t.Fatalf("plug-ui-bundle/1 inventory format changed: %s", bundle.Digest)
	}
	digest, err := webui.FrameBundleDigest(map[string][]byte{"frame.js": assets["frame.js"], "index.html": assets["index.html"]})
	if err != nil || digest != bundle.Digest {
		t.Fatal("map insertion order changed the pinned digest", err)
	}
	for _, name := range []string{"missing", "wrong", "case", "content", "path", "extra", "truncated"} {
		t.Run(name, func(t *testing.T) {
			changed := bundle
			changed.Assets = make(map[string][]byte, len(assets))
			for key, value := range assets {
				changed.Assets[key] = append([]byte(nil), value...)
			}
			switch name {
			case "missing":
				changed.Digest = ""
			case "wrong":
				changed.Digest = strings.Repeat("0", 64)
			case "case":
				changed.Digest = strings.ToUpper(changed.Digest)
			case "content":
				changed.Assets["frame.js"][0] = 'x'
			case "path":
				changed.Assets["renamed.js"] = changed.Assets["frame.js"]
				delete(changed.Assets, "frame.js")
			case "extra":
				changed.Assets["extra.js"] = []byte(`globalThis.extra = true;`)
			case "truncated":
				changed.Assets["frame.js"] = changed.Assets["frame.js"][:1]
			}
			if _, err := webui.New(webui.Config{Frames: []webui.FrameBundle{changed}}); err == nil {
				t.Fatal("drifted or unpinned frame was admitted")
			}
		})
	}
	handler, err := webui.New(webui.Config{Frames: []webui.FrameBundle{bundle}})
	if err != nil {
		t.Fatal(err)
	}
	original := append([]byte(nil), assets["frame.js"]...)
	assets["frame.js"][0] = 'x'
	assets["other.js"] = []byte("different")
	server := httptest.NewServer(handler)
	defer server.Close()
	response, err := server.Client().Get(server.URL + "/ui/frames/pinned/frame.js")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK || !reflect.DeepEqual(data, original) {
		t.Fatal("caller mutation changed the admitted digest-checked bytes", err)
	}
}

func TestBridgeAllowsOnlyGrantedProjectScopedCalls(t *testing.T) {
	bridge, err := webui.NewBridge(webui.BridgeGrant{Project: "web", Methods: []string{"bead.get", "tx.apply"}})
	if err != nil {
		t.Fatal(err)
	}
	call, err := bridge.Authorize([]byte(`{"jsonrpc":"2.0","id":"frame-1","method":"bead.get","params":{"_meta":{"project":"web"},"id":"pl-a"}}`))
	if err != nil || call.Method != "bead.get" {
		t.Fatalf("granted call refused: call=%+v err=%v", call, err)
	}
	for name, raw := range map[string]string{
		"unlisted":      `{"jsonrpc":"2.0","id":1,"method":"bead.ready","params":{"_meta":{"project":"web"}}}`,
		"cross_scope":   `{"jsonrpc":"2.0","id":1,"method":"bead.get","params":{"_meta":{"project":"other"}}}`,
		"missing_scope": `{"jsonrpc":"2.0","id":1,"method":"bead.get","params":{}}`,
		"credential":    `{"jsonrpc":"2.0","id":1,"method":"bead.get","params":{"_meta":{"project":"web"},"token":"secret"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := bridge.Authorize([]byte(raw))
			var refusal *webui.BridgeError
			if !errors.As(err, &refusal) {
				t.Fatalf("got %v, want typed bridge refusal", err)
			}
			if refusal.Code == "" {
				t.Fatal("bridge refusal lost its code")
			}
		})
	}
	if !bridge.Allows("bead.get") || bridge.Allows("bead.ready") {
		t.Fatal("bridge allowlist is not exact")
	}
	pluginCall, err := webui.NewBridge(webui.BridgeGrant{Project: "web", Methods: []string{"plug_call"}})
	if err != nil {
		t.Fatalf("explicit plug_call grant rejected: %v", err)
	}
	if _, err := pluginCall.Authorize([]byte(`{"jsonrpc":"2.0","id":2,"method":"plug_call","params":{"_meta":{"project":"web"}}}`)); err != nil {
		t.Fatalf("explicit plug_call grant refused: %v", err)
	}
}

func TestBridgeRefusesProjectEscapesAtEveryDepth(t *testing.T) {
	bridge, err := webui.NewBridge(webui.BridgeGrant{Project: "web", Methods: []string{"bead.get"}})
	if err != nil {
		t.Fatal(err)
	}
	for name, params := range map[string]string{
		"top_level":         `{"_meta":{"project":"web"},"project":"other"}`,
		"nested":            `{"_meta":{"project":"web"},"selector":{"project":"other"}}`,
		"list":              `{"_meta":{"project":"web"},"operations":[{"project":"other"}]}`,
		"nested_list":       `{"_meta":{"project":"web"},"operations":[[{"project":"other"}]]}`,
		"project_list":      `{"_meta":{"project":"web"},"projects":["web","other"]}`,
		"bad_project_list":  `{"_meta":{"project":"web"},"projects":"other"}`,
		"null_project_list": `{"_meta":{"project":"web"},"projects":null}`,
		"null_project":      `{"_meta":{"project":"web"},"project":null}`,
		"number_project":    `{"_meta":{"project":"web"},"project":7}`,
		"empty_project":     `{"_meta":{"project":"web"},"project":""}`,
	} {
		t.Run(name, func(t *testing.T) {
			message := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"bead.get","params":%s}`, params)
			_, err := bridge.Authorize([]byte(message))
			var refusal *webui.BridgeError
			if !errors.As(err, &refusal) || refusal.Code != "scope_denied" {
				t.Fatalf("project escape accepted: err=%v", err)
			}
		})
	}
	if _, err := bridge.Authorize([]byte(`{"jsonrpc":"2.0","id":1,"method":"bead.get","params":{"_meta":{"project":"web"},"project":"web","projects":["web"],"selector":{"project":"web"},"operations":[[{"project":"web"}]]}}`)); err != nil {
		t.Fatalf("same-project nested/list values were refused: %v", err)
	}
}

func TestBridgeRefusesD16CredentialsAndEgressCapabilities(t *testing.T) {
	for _, method := range []string{"plugin.plan", "plugin.apply", "ontology.apply", "network.fetch", "http.request", "secret.get"} {
		t.Run(method, func(t *testing.T) {
			_, err := webui.NewBridge(webui.BridgeGrant{Project: "web", Methods: []string{method}})
			var refusal *webui.BridgeError
			if !errors.As(err, &refusal) || refusal.Code != "invalid_grant" {
				t.Fatalf("grant accepted %q: err=%v", method, err)
			}
		})
	}
	bridge, err := webui.NewBridge(webui.BridgeGrant{Project: "web", Methods: []string{"plug.call"}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = bridge.Authorize([]byte(`{"jsonrpc":"2.0","id":1,"method":"plug.call","params":{"_meta":{"project":"web"},"url":"https://outside.example"}}`))
	var refusal *webui.BridgeError
	if !errors.As(err, &refusal) || refusal.Code != "bridge_field_denied" {
		t.Fatalf("egress field escaped bridge: err=%v", err)
	}
}

func TestEmbeddedFrameUsesOpaqueNoEgressCSPAndHostBinding(t *testing.T) {
	h, err := webui.New(webui.Config{
		Project: "web",
		Frames: []webui.FrameBundle{pinFrameBundle(t, webui.FrameBundle{
			ID:    "linear",
			Title: "Linear panel",
			Grant: webui.BridgeGrant{Methods: []string{"bead.get"}},
			Assets: map[string][]byte{
				"index.html": []byte(`<!doctype html><script src="./frame.js"></script>`),
				"frame.js":   []byte(`window.parent.postMessage({jsonrpc:"2.0",id:"ready",method:"bead.get",params:{}},"*");`),
			},
		})},
	})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(h)
	t.Cleanup(server.Close)
	request, err := http.NewRequest(http.MethodGet, server.URL+"/ui/frames/linear/index.html", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Origin", "null")
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("frame response status=%d err=%v", response.StatusCode, err)
	}
	csp := response.Header.Get("Content-Security-Policy")
	for _, want := range []string{"sandbox allow-scripts", "default-src 'none'", "connect-src 'none'", "form-action 'none'", "frame-ancestors 'self'"} {
		if !strings.Contains(csp, want) {
			t.Fatalf("frame CSP missing %q: %s", want, csp)
		}
	}
	if strings.Contains(csp, "allow-same-origin") || response.Header.Get("X-Frame-Options") != "SAMEORIGIN" {
		t.Fatalf("frame is not opaque/host-bound: CSP=%q XFO=%q", csp, response.Header.Get("X-Frame-Options"))
	}
	for _, directive := range []string{"script-src", "style-src", "img-src"} {
		if !strings.Contains(csp, directive+" "+server.URL+"/ui/frames/linear/") {
			t.Fatalf("%s is not confined to the admitted bundle: %s", directive, csp)
		}
	}
	if response.Header.Get("Cross-Origin-Resource-Policy") != "cross-origin" || response.Header.Get("Access-Control-Allow-Origin") != "null" || response.Header.Get("Access-Control-Allow-Credentials") != "" {
		t.Fatal("opaque-frame assets did not receive non-credentialed resource admission")
	}
	if !strings.Contains(string(body), "frame.js") {
		t.Fatal("embedded frame lost its asset reference")
	}
	duplicateOrigin, err := http.NewRequest(http.MethodGet, server.URL+"/ui/frames/linear/index.html", nil)
	if err != nil {
		t.Fatal(err)
	}
	duplicateOrigin.Header.Add("Origin", "null")
	duplicateOrigin.Header.Add("Origin", "http://other.example")
	duplicateResponse, err := server.Client().Do(duplicateOrigin)
	if err != nil {
		t.Fatal(err)
	}
	duplicateResponse.Body.Close()
	if duplicateResponse.StatusCode != http.StatusForbidden {
		t.Fatalf("duplicate opaque origins were accepted: %d", duplicateResponse.StatusCode)
	}
	configResponse, err := server.Client().Get(server.URL + "/ui/config.json")
	if err != nil {
		t.Fatal(err)
	}
	configBody, err := io.ReadAll(configResponse.Body)
	configResponse.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Frames []struct {
			Src     string   `json:"src"`
			Methods []string `json:"methods"`
		} `json:"frames"`
	}
	if err := json.Unmarshal(configBody, &config); err != nil || len(config.Frames) != 1 || config.Frames[0].Src != "/ui/frame-hosts/linear/index.html" || len(config.Frames[0].Methods) != 1 {
		t.Fatalf("frame descriptor is not embedded safely: %s err=%v", configBody, err)
	}
	wrapper, err := server.Client().Get(server.URL + config.Frames[0].Src)
	if err != nil {
		t.Fatal(err)
	}
	defer wrapper.Body.Close()
	wrapperCSP := wrapper.Header.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "frame-src " + server.URL + "/ui/frames/linear/index.html;", "script-src " + server.URL + "/ui/frame-host.js;", "connect-src 'none'"} {
		if !strings.Contains(wrapperCSP, want) {
			t.Fatalf("trusted wrapper lacks exact-entry containment %q: %s", want, wrapperCSP)
		}
	}
	if wrapper.StatusCode != http.StatusOK || strings.Contains(wrapperCSP, "frame-src 'self'") {
		t.Fatal("trusted wrapper allows an unrelated document")
	}
}

func TestFrameBundleRejectsCredentialOrNetworkCode(t *testing.T) {
	for name, source := range map[string][]byte{
		"fetch":  []byte(`<script>fetch("https://outside.example")</script>`),
		"cookie": []byte(`<script>document.cookie</script>`),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := webui.New(webui.Config{Frames: []webui.FrameBundle{pinFrameBundle(t, webui.FrameBundle{
				ID: "unsafe", Grant: webui.BridgeGrant{Project: "default"},
				Assets: map[string][]byte{"index.html": source},
			})}})
			if err == nil || !strings.Contains(err.Error(), "credentials or network egress") {
				t.Fatalf("unsafe frame accepted: %v", err)
			}
		})
	}
}

func TestBridgeRefusesProtectedEffectsAndProofCarriersGoAndJS(t *testing.T) {
	forbiddenMethods := []string{
		"gate.attest", "gate.Attest",
		"identity.stop", "identity.bind", "identity.revoke",
		"grant.create", "grant.revoke",
		"ontology.apply", "ontology.plan",
		"presence.challenge", "presence.verify", "presence.Challenge", "presence.Verify",
		"auth.stepUp.begin", "auth.stepUp.complete", "auth.enroll", "auth.callback",
		"authn.verify", "attestation.submit", "enrollment.begin",
		"plugin.plan", "plugin.apply",
		"network.fetch", "http.request", "secret.get",
	}
	for _, method := range forbiddenMethods {
		t.Run("grant_denies_"+method, func(t *testing.T) {
			if _, err := webui.NewBridge(webui.BridgeGrant{Project: "web", Methods: []string{method}}); err == nil {
				t.Fatalf("bridge grant admitted protected method %q", method)
			}
		})
	}

	// Legacy collaboration methods remain permitted under original scoping rules.
	allowedCollab := []string{"presence.list", "presence.set", "presence.watch", "session.open", "session.close", "bead.get", "plug_call"}
	bridge, err := webui.NewBridge(webui.BridgeGrant{Project: "web", Methods: allowedCollab})
	if err != nil {
		t.Fatalf("bridge refused permitted collaboration methods: %v", err)
	}
	for _, method := range []string{"presence.list", "presence.set", "presence.watch", "session.open", "session.close"} {
		raw := fmt.Sprintf(`{"jsonrpc":"2.0","id":"ok","method":%q,"params":{"_meta":{"project":"web"}}}`, method)
		if _, err := bridge.Authorize([]byte(raw)); err != nil {
			t.Fatalf("permitted collaboration method %q refused: %v", method, err)
		}
	}

	// Generic wrapper cannot forward protected inner methods.
	for _, inner := range []string{"gate.attest", "identity.stop", "ontology.apply", "presence.challenge", "presence.verify", "grant.create"} {
		raw := fmt.Sprintf(`{"jsonrpc":"2.0","id":"wrap","method":"plug_call","params":{"_meta":{"project":"web"},"method":%q}}`, inner)
		_, err := bridge.Authorize([]byte(raw))
		var refusal *webui.BridgeError
		if !errors.As(err, &refusal) || refusal.Code != "method_not_granted" {
			t.Fatalf("plug_call wrapper admitted protected method %q: err=%v", inner, err)
		}
	}
	if _, err := bridge.Authorize([]byte(`{"jsonrpc":"2.0","id":"wrap-ok","method":"plug_call","params":{"_meta":{"project":"web"},"method":"presence.list"}}`)); err != nil {
		t.Fatalf("plug_call wrapper refused ordinary collaboration method: %v", err)
	}

	// Recursive denial of humanPresence/challengeId case variants across objects and nested arrays.
	proofPayloads := map[string]string{
		"top_humanPresence":         `{"_meta":{"project":"web"},"humanPresence":{"mode":"presence_check"}}`,
		"upper_HUMANPRESENCE":       `{"_meta":{"project":"web"},"HUMANPRESENCE":"x"}`,
		"mixed_HumanPresence":       `{"_meta":{"project":"web"},"nested":{"HumanPresence":{"proof":"p"}}}`,
		"snake_human_presence":      `{"_meta":{"project":"web"},"nested":{"human_presence":{"proof":"p"}}}`,
		"top_challengeId":           `{"_meta":{"project":"web"},"challengeId":"c-1"}`,
		"upper_CHALLENGEID":         `{"_meta":{"project":"web"},"CHALLENGEID":"c-1"}`,
		"snake_challenge_id":        `{"_meta":{"project":"web"},"items":[{"challenge_id":"c-1"}]}`,
		"nested_array_human":        `{"_meta":{"project":"web"},"ops":[[{"HumanPresence":"x"}]]}`,
		"deep_nested_array_chal":    `{"_meta":{"project":"web"},"ops":[[[{"ChallengeId":"c-2"}]]]}`,
		"nested_presence_handle":    `{"_meta":{"project":"web"},"ops":[[{"presenceHandle":"h-1"}]]}`,
		"nested_attestation_proof":  `{"_meta":{"project":"web"},"ops":[[{"attestationProof":"p-1"}]]}`,
	}
	for name, params := range proofPayloads {
		t.Run("field_denies_"+name, func(t *testing.T) {
			raw := fmt.Sprintf(`{"jsonrpc":"2.0","id":"proof","method":"bead.get","params":%s}`, params)
			_, err := bridge.Authorize([]byte(raw))
			var refusal *webui.BridgeError
			if !errors.As(err, &refusal) || refusal.Code != "bridge_field_denied" {
				t.Fatalf("proof carrier %s escaped Go bridge: err=%v", name, err)
			}
		})
	}

	// Verify the embedded static/app.js bridge guard matches Go identically.
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatalf("node required for JS bridge parity test: %v", err)
	}
	handler, err := webui.New(webui.Config{Project: "web"})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(handler)
	defer srv.Close()
	resp, err := srv.Client().Get(srv.URL + "/ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	appJS, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("fetch /ui/app.js: status=%d err=%v", resp.StatusCode, err)
	}
	src := string(appJS)
	start := strings.Index(src, "const bridgeDeniedMethods")
	end := strings.Index(src, "function bridgeProjectDenied")
	if start < 0 || end <= start {
		t.Fatalf("could not locate bridge guard section in app.js")
	}
	guardSlice := src[start:end]
	forbiddenJSON, _ := json.Marshal(forbiddenMethods)
	allowedJSON, _ := json.Marshal([]string{"presence.list", "presence.set", "presence.watch", "session.open", "session.close", "bead.get"})
	payloadList := make([]json.RawMessage, 0, len(proofPayloads))
	for _, p := range proofPayloads {
		payloadList = append(payloadList, json.RawMessage(p))
	}
	payloadsJSON, _ := json.Marshal(payloadList)
	jsScript := fmt.Sprintf(`
%s
const forbidden = %s;
for (const m of forbidden) {
  if (!bridgeMethodDenied(m)) throw new Error("JS failed to deny method: " + m);
  if (!bridgeWrapperDenied("plug_call", { method: m })) throw new Error("JS failed to deny wrapped method: " + m);
}
const allowed = %s;
for (const m of allowed) {
  if (bridgeMethodDenied(m)) throw new Error("JS wrongly denied allowed method: " + m);
  if (bridgeWrapperDenied("plug_call", { method: m })) throw new Error("JS wrongly denied wrapped allowed method: " + m);
}
const payloads = %s;
for (const p of payloads) {
  if (!bridgeFieldDenied(p)) throw new Error("JS failed to deny proof carrier: " + JSON.stringify(p));
}
if (bridgeFieldDenied({ _meta: { project: "web" }, id: "p-1", ops: [[{ title: "clean" }]] })) {
  throw new Error("JS wrongly denied clean payload");
}
console.log("JS_BRIDGE_PARITY_OK");
`, guardSlice, forbiddenJSON, allowedJSON, payloadsJSON)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, node, "-e", jsScript).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "JS_BRIDGE_PARITY_OK") {
		t.Fatalf("JS bridge parity check failed: err=%v out=%s", err, string(out))
	}
}

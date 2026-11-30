package composition

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
	"github.com/buildbetter-app/plugs/internal/server/transport/mcp"
)

// Node data goes through the admitted RPC transport with the caller's own
// headers and current policy.
const nodeMedia = "application/vnd.plug.node+json"

type nodeHTTP struct {
	authority string
	enabled   func(context.Context) (bool, error)
	rpc       http.Handler
}

// ServeNodeHTTP handles a request only when it belongs to the configured
// ledger's node route. Its data reads go through the runtime's RPC handler.
func (r *Runtime) ServeNodeHTTP(w http.ResponseWriter, req *http.Request) bool {
	h := nodeHTTP{authority: r.config.Authority, enabled: r.Service.NodeReferencesEnabled, rpc: r.HTTPHandler}
	return h.serve(w, req)
}

func (h nodeHTTP) serve(w http.ResponseWriter, r *http.Request) bool {
	if h.authority == "" || r.Method != http.MethodGet {
		return false
	}
	path := r.URL.EscapedPath()
	if r.URL.Path == mcp.Path && r.Header.Get("Accept") != nodeMedia {
		return false
	}
	if path == "/" || strings.Count(path, "/") != 1 {
		// The standard mux canonicalizes dot segments and doubled slashes with
		// redirects. A malformed link must not silently select a different node.
		for _, segment := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
			if segment == "." || segment == ".." || (segment == "" && path != "/" && strings.Contains(path, "//")) {
				http.NotFound(w, r)
				return true
			}
		}
		return false
	}
	if authn.EffectiveHost(r) != h.authority || authn.EffectiveScheme(r) != "https" {
		// The existing UI route redirects its directory name to /ui/. A
		// request outside the HTTPS node authority still uses that route.
		if path == "/ui" {
			return false
		}
		http.NotFound(w, r)
		return true
	}
	u, err := model.ParseNodeURI("https://" + authn.EffectiveHost(r) + r.URL.RequestURI())
	var refusal *model.Error
	if err != nil && (!errors.As(err, &refusal) || refusal.Data.Code != model.CodeUnsupported) {
		http.NotFound(w, r)
		return true
	}
	if refusal == nil && len(r.Header.Values("Plug-RPC")) == 0 {
		return false
	}
	active, err := h.enabled(r.Context())
	if err != nil {
		http.Error(w, "ledger unavailable", http.StatusServiceUnavailable)
		return true
	}
	if !active {
		// Publish the new URI diagnostic only after confirming cutover.
		if refusal != nil {
			http.NotFound(w, r)
			return true
		}
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	if refusal != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(refusal.Data)
		return true
	}
	h.read(w, r, u)
	return true
}

type nodeRPCEnvelope struct {
	Result json.RawMessage
	Error  *struct {
		Data struct {
			Code    string
			Details struct{ ID, CanonicalURI string }
		}
	}
}

type nodeRPCResponse struct {
	header http.Header
	status int
	bytes.Buffer
}

func (c *nodeRPCResponse) Header() http.Header    { return c.header }
func (c *nodeRPCResponse) WriteHeader(status int) { c.status = status }

// Reuse authn, lease epoch, deadlines, concurrency admission, schema checks
// and principal/caveat authorization from a normal POST. No credential, RPC
// marker, project or request body is taken from a URL parameter.
func (h nodeHTTP) call(r *http.Request, method string, params map[string]any) (nodeRPCEnvelope, int) {
	var out nodeRPCEnvelope
	raw, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": "node", "method": method, "params": params})
	if err != nil {
		return out, http.StatusInternalServerError
	}
	probe := r.Clone(r.Context())
	probe.Method = http.MethodPost
	probe.URL = &url.URL{Path: httpjson.Path}
	probe.RequestURI = httpjson.Path
	probe.Header.Set("Content-Type", "application/json")
	buffer := bytes.NewReader(raw)
	probe.Body = io.NopCloser(buffer)
	probe.ContentLength = int64(buffer.Len())
	capture := &nodeRPCResponse{header: make(http.Header), status: http.StatusOK}
	h.rpc.ServeHTTP(capture, probe)
	if capture.status != http.StatusOK {
		return out, capture.status
	}
	if err := json.Unmarshal(capture.Bytes(), &out); err != nil {
		return nodeRPCEnvelope{}, http.StatusBadGateway
	}
	return out, http.StatusOK
}

func (h nodeHTTP) read(w http.ResponseWriter, r *http.Request, u model.PlugURI) {
	args := map[string]any{"value": u.Ref}
	get := map[string]any{}
	if u.Revision != nil {
		asOf := map[string]any{"revision": *u.Revision}
		args["asOf"], get["asOf"] = asOf, asOf
	}
	resolved, status := h.call(r, "node.resolve", args)
	if resolved.Error != nil && resolved.Error.Data.Code == "slug_retired" && status == http.StatusOK {
		details := resolved.Error.Data.Details
		body := map[string]string{"code": "slug_retired"}
		if dest, ok := model.RetiredNodeDestination(details.ID, details.CanonicalURI, h.authority); ok {
			dest.Authority = h.authority
			canonical := dest.HTTPS()
			w.Header().Set("Link", "<"+canonical+">; rel=\"canonical\"")
			body["canonical"] = canonical
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusGone)
		_ = json.NewEncoder(w).Encode(body)
		return
	}
	if !nodeRPCOK(w, resolved, status) {
		return
	}
	var node struct{ ID string }
	if err := json.Unmarshal(resolved.Result, &node); err != nil || node.ID == "" {
		http.Error(w, "invalid node response", http.StatusBadGateway)
		return
	}
	get["id"] = model.NodeRefByID(node.ID)
	result, status := h.call(r, "bead.get", get)
	if !nodeRPCOK(w, result, status) {
		return
	}
	u.Ref = node.ID
	if canonical := u.HTTPS(); canonical != "" {
		w.Header().Set("Link", "<"+canonical+">; rel=\"canonical\"")
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(result.Result)
}

func nodeRPCOK(w http.ResponseWriter, response nodeRPCEnvelope, status int) bool {
	if status == http.StatusOK && response.Error == nil && len(response.Result) != 0 {
		return true
	}
	if status == http.StatusOK {
		status = http.StatusNotFound
		if response.Error != nil {
			switch response.Error.Data.Code {
			case "history_gone", "cursor_expired":
				status = http.StatusGone
			case "busy", "authz_unavailable", "internal_error":
				status = http.StatusServiceUnavailable
			case "unauthenticated", "token_expired":
				status = http.StatusUnauthorized
			}
		}
	}
	http.Error(w, http.StatusText(status), status)
	return false
}

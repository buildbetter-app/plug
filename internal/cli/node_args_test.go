package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/client"
	"github.com/buildbetter-app/plugs/internal/core/model"
)

func legacyCapabilitiesResponse(id any) ([]byte, error) {
	catalog, err := wire.DefaultCatalog()
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "error": catalog.NewError("method_not_found", "", nil)})
}

func TestCLIEncodedSlashSuggestsSlugBeforeRPC(t *testing.T) {
	const uri = "plug:///workflow:item%2fab12"
	transport := new(nodeArgTransport)
	c, err := client.New(transport, "local", "node-test")
	if err != nil {
		t.Fatal(err)
	}
	session := Session{Client: c, Out: io.Discard, Err: io.Discard}
	for _, args := range [][]string{{"get", uri}, {"gate", "approve", uri}, {"history", "get", uri}, {"history", "--id", uri + "?rev=7"}} {
		err := session.Run(t.Context(), args)
		var refusal *model.Error
		if !errors.As(err, &refusal) || refusal.Data.Code != model.CodeUnsupported || !strings.Contains(refusal.Data.Hint, "slug") || len(transport.calls) != 0 {
			t.Fatalf("%v: %v, RPC calls %v", args, err, transport.calls)
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected HTTP request to %s", r.URL.Path)
		http.NotFound(w, r)
	}))
	defer server.Close()
	t.Setenv("PLUG_TOKEN", "")
	var stderr bytes.Buffer
	if exit := Execute(t.Context(), []string{"--server", server.URL, "get", uri}, nil, io.Discard, &stderr); exit != 1 ||
		!strings.Contains(stderr.String(), "unsupported") || !strings.Contains(stderr.String(), "slug") || strings.Contains(stderr.String(), "ab12") {
		t.Fatalf("exit %d, stderr %q", exit, stderr.String())
	}
}

type nodeArgTransport struct {
	calls []struct {
		Method string
		Params map[string]any
	}
	writeErr *wire.Error
}

func (f *nodeArgTransport) RoundTrip(ctx context.Context, raw []byte) ([]byte, error) {
	var call struct {
		Method string
		ID     string
		Params map[string]any
	}
	if err := json.Unmarshal(raw, &call); err != nil {
		return nil, err
	}
	f.calls = append(f.calls, struct {
		Method string
		Params map[string]any
	}{call.Method, call.Params})
	reply := map[string]any{"jsonrpc": "2.0", "id": call.ID}
	switch call.Method {
	case "node.capabilities":
		reply["result"] = map[string]bool{"scalarWriteReferences": true}
	case "gate.approve":
		if f.writeErr != nil {
			reply["error"] = f.writeErr
			break
		}
		reply["result"] = map[string]any{"commit": map[string]any{"revision": 2, "results": []any{map[string]any{"ref": map[string]any{"id": "0000000001"}, "revision": 2}}, "warnings": []any{}}, "state": "resolved", "approvals": 1}
	default:
		return nil, fmt.Errorf("unexpected test method %s", call.Method)
	}
	return json.Marshal(reply)
}

func TestCLIScalarLookupAndAuthorityBeforeMutation(t *testing.T) {
	f := new(nodeArgTransport)
	c, err := client.New(f, "local", "node-test")
	if err != nil {
		t.Fatal(err)
	}
	session := Session{Client: c, Authority: "plug.example.com", Out: io.Discard, Err: io.Discard}
	for _, arg := range []string{"payments", "plug:///payments", "plug://plug.example.com/payments", "https://plug.example.com/payments"} {
		f.calls = nil
		err := session.Run(t.Context(), []string{"gate", "approve", arg, "--expect", "1"})
		if err != nil || len(f.calls) != 2 || f.calls[0].Method != "node.capabilities" || f.calls[0].Params["value"] != nil {
			t.Fatalf("%s: %+v %v", arg, f.calls, err)
		}
		target := f.calls[1].Params["id"]
		expect := f.calls[1].Params["expect"].([]any)[0].(map[string]any)["ref"]
		if target != "payments" || expect != target {
			t.Fatal(f.calls[1])
		}
	}
	f.calls = nil
	for _, args := range [][]string{{"link", "payments", "plug://other.example/private", "--kind", "blocks"}, {"gate", "approve", "plug:///payments?rev=1"}, {"get", "plug:///payments?rev=1", "--as-of", "2"}} {
		if err := session.Run(t.Context(), args); err == nil || len(f.calls) != 0 {
			t.Fatalf("invalid URI initiated an RPC: %q", args)
		}
	}
	catalog, err := wire.NodeCatalog()
	if err != nil {
		t.Fatal(err)
	}
	f.writeErr = catalog.NewError("slug_retired", "", map[string]any{"id": "0000000001", "canonicalURI": "plug://plug.example.com/0000000001"})
	// The second request presents the original slug and the caller's key. Only
	// the writer decides whether it is a committed replay or a new mutation.
	key := strings.Repeat("a", 32)
	if err := session.Run(t.Context(), []string{"gate", "approve", "retired", "--idempotency-key", key}); err == nil || !strings.Contains(err.Error(), "plug://plug.example.com/0000000001") || len(f.calls) != 2 {
		t.Fatalf("retired mutation: %+v %v", f.calls, err)
	}
	if ref := f.calls[1].Params["id"]; ref != "retired" || f.calls[1].Params["_meta"].(map[string]any)["idempotencyKey"] != key {
		t.Fatal("retired write lost its spelling or receipt key", f.calls[1])
	}
	f.writeErr = nil
	if err := session.Run(t.Context(), []string{"gate", "approve", "retired", "--idempotency-key", key}); err != nil {
		t.Fatal("writer's replay was not returned", err)
	}
}

func TestCLINodeArgumentsRetainPinAndCoreFields(t *testing.T) {
	for _, args := range [][]string{{"create", "--name", "Payments", "--slug", "payments"}, {"update", "old", "--clear-slug"}} {
		cmd, err := ParseCommand(args)
		if err != nil {
			t.Fatal(err)
		}
		value, present := cmd.Params["slug"]
		if !present || args[0] == "create" && (value != "payments" || cmd.Params["name"] != "Payments") || args[0] == "update" && value != nil {
			t.Fatalf("%q: %+v", args, cmd.Params)
		}
	}
	history, err := ParseCommand([]string{"history", "get", "plug:///old?rev=100"})
	if err != nil || history.Params["asOf"].(map[string]any)["revision"] != json.Number("100") {
		t.Fatal(history, err)
	}
	cmd, err := ParseCommand([]string{"gate", "approve", `{"slug":"payments"}`, "--expect", "1"})
	if err != nil {
		t.Fatal(err)
	}
	s := Session{}
	if err := s.resolveNodeArguments(t.Context(), cmd); err != nil {
		t.Fatal(err)
	}
	target := cmd.Params["id"].(map[string]any)
	if len(target) != 1 || target["slug"] != "payments" {
		t.Fatal(target)
	}
}

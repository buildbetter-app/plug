// Package client carries canonical JSON-RPC bytes over a supplied transport.
package client

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync/atomic"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/model"
)

type Transport interface {
	RoundTrip(context.Context, []byte) ([]byte, error)
}

type Client struct {
	transport   Transport
	catalog     *wire.Catalog
	nodeCatalog *wire.Catalog
	scope       *model.ScopeSelector
	project     string
	agent       string
	sequence    atomic.Uint64
}

func New(transport Transport, project, agent string) (*Client, error) {
	if transport == nil {
		return nil, fmt.Errorf("client requires a transport")
	}
	catalog, err := wire.DefaultCatalog()
	if err != nil {
		return nil, err
	}
	nodes, err := wire.NodeCatalog()
	if err != nil {
		return nil, err
	}
	return &Client{transport: transport, catalog: catalog, nodeCatalog: nodes, project: project, agent: agent}, nil
}

// NewScoped addresses one declared scope on a migrated ledger.
func NewScoped(transport Transport, scope model.ScopeSelector, agent string) (*Client, error) {
	if err := scope.Validate(); err != nil {
		return nil, err
	}
	c, err := New(transport, "", agent)
	if err != nil {
		return nil, err
	}
	c.scope = &scope
	return c, nil
}

// Project returns the client's default project for commands whose wire
// descriptor requires an explicit project parameter.
func (c *Client) Project() string { return c.project }

// Result retains the complete result, including every warning. IdempotencyKey
// is supplied even after a lost response so a caller can explicitly retry the
// same operation. Replayed is response metadata, separate from the stored result.
// Call never retries a write using a new key.
type Result struct {
	JSON           json.RawMessage
	IdempotencyKey string
	Replayed       bool
}

func (c *Client) Call(ctx context.Context, method string, params map[string]any, key string) (Result, error) {
	return c.call(ctx, method, params, key, true)
}

// ServerHello discovers the server's configured default without supplying a
// client-local project. This request works with both public catalog versions.
func (c *Client) ServerHello(ctx context.Context) (Result, error) {
	return c.call(ctx, "server.hello", nil, "", false)
}

func (c *Client) call(ctx context.Context, method string, params map[string]any, key string, includeMeta bool) (Result, error) {
	var result Result
	if err := ctx.Err(); err != nil {
		return result, err
	}
	catalog := c.catalog
	if c.scope != nil {
		if !wire.ScopedMethod(method) {
			return result, c.nodeCatalog.NewError("unsupported", "this method does not yet support a typed scope", nil)
		}
		catalog = c.nodeCatalog
	}
	desc, ok := catalog.Descriptor(method)
	if !ok {
		catalog = c.nodeCatalog
		desc, ok = catalog.Descriptor(method)
	}
	if !ok {
		return result, c.catalog.NewError("method_not_found", "", nil)
	}
	if _, present := params["_meta"]; present {
		return result, fmt.Errorf("pass metadata through client options, not params._meta")
	}
	if desc.Idempotency == "required" {
		if key == "" {
			var random [32]byte
			if _, err := rand.Read(random[:]); err != nil {
				return result, err
			}
			key = hex.EncodeToString(random[:])
		}
		if err := wire.ValidateIdempotencyKey(key); err != nil {
			return result, err
		}
	} else if key != "" {
		return result, fmt.Errorf("idempotency key is only valid for a write")
	}
	result.IdempotencyKey = key
	copy := make(map[string]any, len(params)+1)
	for k, v := range params {
		copy[k] = v
	}
	if includeMeta {
		copy["_meta"] = wire.Meta{Project: c.project, Scope: c.scope, Agent: c.agent, IdempotencyKey: key}
	}
	paramsJSON, err := json.Marshal(copy)
	if err != nil {
		return result, err
	}
	if err := catalog.ValidateParams(desc, paramsJSON); err != nil {
		nodeDesc, ok := c.nodeCatalog.Descriptor(method)
		if !ok || catalog == c.nodeCatalog || c.nodeCatalog.ValidateParams(nodeDesc, paramsJSON) != nil {
			return result, err
		}
		catalog, desc = c.nodeCatalog, nodeDesc
	}
	id := fmt.Sprintf("plug-%d", c.sequence.Add(1))
	request, err := json.Marshal(struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      string          `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
	}{"2.0", id, method, paramsJSON})
	if err != nil {
		return result, err
	}
	response, err := c.transport.RoundTrip(ctx, request)
	if err != nil {
		return result, err
	}
	value, err := wire.DecodeJSON(response)
	if err != nil {
		return result, fmt.Errorf("invalid RPC response: %w", err)
	}
	envelope, ok := value.(map[string]any)
	if !ok || envelope["jsonrpc"] != "2.0" || envelope["id"] != id {
		return result, fmt.Errorf("RPC response version or ID does not match request")
	}
	_, hasResult := envelope["result"]
	_, hasError := envelope["error"]
	if hasResult == hasError {
		return result, fmt.Errorf("RPC response must contain exactly one of result or error")
	}
	for k := range envelope {
		if k != "jsonrpc" && k != "id" && k != "result" && k != "error" && k != "_meta" {
			return result, fmt.Errorf("unknown RPC response member %q", k)
		}
	}
	if meta, present := envelope["_meta"]; present {
		object, ok := meta.(map[string]any)
		if !hasResult || desc.Idempotency != "required" || !ok || len(object) != 1 || object["replayed"] != true {
			return result, fmt.Errorf("invalid RPC replay response metadata")
		}
		result.Replayed = true
	}
	if hasError {
		raw, err := json.Marshal(envelope["error"])
		if err != nil {
			return result, err
		}
		remote, err := decodeRemoteError(c.nodeCatalog, raw)
		if err != nil {
			return result, err
		}
		return result, remote
	}
	result.JSON, err = json.Marshal(envelope["result"])
	if err != nil {
		return result, err
	}
	if err := catalog.ValidateResult(desc, result.JSON); err != nil {
		nodeDesc, ok := c.nodeCatalog.Descriptor(method)
		if !ok || catalog == c.nodeCatalog || c.nodeCatalog.ValidateResult(nodeDesc, result.JSON) != nil {
			return result, fmt.Errorf("RPC result violates contract: %w", err)
		}
	}
	return result, nil
}

func decodeRemoteError(catalog *wire.Catalog, raw []byte) (*wire.Error, error) {
	var remote wire.Error
	if err := wire.DecodeInto(raw, &remote); err != nil {
		return nil, fmt.Errorf("invalid RPC error: %w", err)
	}
	canonical := catalog.NewError(remote.Data.Code, "", nil)
	if canonical.Data.Code != remote.Data.Code || canonical.Code != remote.Code || canonical.Data.Retryable != remote.Data.Retryable {
		return nil, fmt.Errorf("RPC error violates catalog")
	}
	if err := catalog.ValidateError(&remote); err != nil {
		return nil, fmt.Errorf("RPC error data violates contract: %w", err)
	}
	return &remote, nil
}

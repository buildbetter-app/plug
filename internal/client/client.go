// Package client carries canonical JSON-RPC bytes over a supplied transport.
package client

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync/atomic"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/model"
)

type Transport interface {
	RoundTrip(context.Context, []byte) ([]byte, error)
}

type Client struct {
	transport       Transport
	catalog         *wire.Catalog
	nodeCatalog     *wire.Catalog
	project         string
	scope           *model.ScopeSelector
	projectExplicit bool
	typed           atomic.Bool
	agent           string
	sequence        atomic.Uint64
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
	return &Client{transport: transport, catalog: catalog, nodeCatalog: nodes, project: project, agent: agent, projectExplicit: true}, nil
}

// NewScoped uses the typed selector, even if the peer still serves the legacy contract.
func NewScoped(transport Transport, scope model.ScopeSelector, agent string) (*Client, error) {
	if err := scope.Validate(); err != nil {
		return nil, err
	}
	c, err := New(transport, "", agent)
	if err != nil {
		return nil, err
	}
	c.scope = &scope
	c.typed.Store(true)
	return c, nil
}

// NewSelecting preserves an explicit legacy selector and negotiates an omitted
// selector only upon a server refusal that guarantees the call did not run.
func NewSelecting(transport Transport, project, agent string, explicit bool) (*Client, error) {
	c, err := New(transport, project, agent)
	if err == nil {
		c.projectExplicit = explicit
	}
	return c, err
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
	typed := c.typed.Load()
	result, err := c.call(ctx, method, params, key, typed)
	var refusal *wire.Error
	if !typed && !c.projectExplicit && errors.As(err, &refusal) &&
		refusal.Data.Code == "scope_selector_removed" && refusal.Data.Details["input"] == "_meta.project" {
		if _, legacy := params["project"]; !legacy {
			c.typed.Store(true)
			return c.call(ctx, method, params, result.IdempotencyKey, true)
		}
	}
	return result, err
}

func (c *Client) call(ctx context.Context, method string, params map[string]any, key string, typed bool) (Result, error) {
	var result Result
	if err := ctx.Err(); err != nil {
		return result, err
	}
	catalog := c.catalog
	if typed {
		catalog = c.nodeCatalog
		if input := wire.RemovedScopeSelector(method, params); input != "" {
			return result, catalog.NewError("scope_selector_removed", "use _meta.scope with type and id", map[string]any{"input": input, "replacement": "_meta.scope"})
		}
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
	if method != "server.hello" || typed && c.scope != nil {
		meta := wire.Meta{Project: c.project, Agent: c.agent, IdempotencyKey: key}
		if typed {
			meta.Project, meta.Scope = "", c.scope
		}
		copy["_meta"] = meta
	}
	if method == "ontology.schema" && !typed {
		if _, present := copy["project"]; !present {
			copy["project"] = c.project
		}
	}
	paramsJSON, err := json.Marshal(copy)
	if err != nil {
		return result, err
	}
	if err := catalog.ValidateParams(desc, paramsJSON); err != nil {
		nodeDesc, ok := c.nodeCatalog.Descriptor(method)
		if !typed && ok {
			nodeDesc = wire.LegacyNodeMetadata(nodeDesc)
			if c.nodeCatalog.ValidateParams(nodeDesc, paramsJSON) == nil {
				catalog, desc = c.nodeCatalog, nodeDesc
			} else {
				return result, err
			}
		} else {
			return result, err
		}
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
		if method == "node.capabilities" {
			legacy := map[string]bool{"scalarWriteReferences": true}
			if expected, _ := json.Marshal(legacy); string(result.JSON) == string(expected) {
				return result, nil
			}
		}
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

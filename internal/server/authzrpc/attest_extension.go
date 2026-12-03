package authzrpc

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
)

// AttestPortsFactory builds the complete gate.attest port composition from
// the live host binding during BindHost: the principals, presence,
// authority, fence, sealed-instance, policy, gate-node and checkpoint-plane
// ports plus the clock. It runs once per extension, against the same store,
// lease, checker and ontology the stock fixed bindings use, and must supply
// every port; the writer refuses a nil one, so there is no permit-all
// default.
type AttestPortsFactory func(*HostBinding) (gateattest.Ports, error)

// AttestExtension is the provisional generalized ontology V1 host extension
// that registers the protected gate.attest writer route. Every write goes
// through gateattest.Writer, bound to the host's store and lease and to the
// ports the factory composes; the extension itself holds no policy, grant
// or principal fact. One value binds exactly one host.
type AttestExtension struct {
	build AttestPortsFactory

	mu     sync.Mutex
	used   bool
	writer *gateattest.Writer
}

var _ HostExtension = (*AttestExtension)(nil)

// NewAttestExtension returns an unbound gate.attest extension. A nil factory
// is refused: the extension never supplies a port of its own.
func NewAttestExtension(build AttestPortsFactory) (*AttestExtension, error) {
	if build == nil {
		return nil, errors.New("authzrpc: the gate.attest extension requires a ports factory")
	}
	return &AttestExtension{build: build}, nil
}

// BindHost runs once. It requires the bounded catalog to describe
// gate.attest, builds the ports from the live binding, constructs the
// writer over the binding's store and lease, and registers the route on the
// binding's registry before the dispatcher snapshots it. A second call is
// refused even when the first failed, so a half-bound extension is never
// reused against another host.
func (e *AttestExtension) BindHost(_ context.Context, b *HostBinding) error {
	if e == nil || e.build == nil {
		return errors.New("authzrpc: the gate.attest extension is not constructed")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.used {
		return errors.New("authzrpc: the gate.attest extension binds exactly one host")
	}
	e.used = true
	if b == nil || nilValue(b.Store) || nilValue(b.Lease) || b.Registry == nil {
		return errors.New("authzrpc: the gate.attest extension requires the host store, lease and registry")
	}
	if _, ok := b.Registry.Catalog().Descriptor(gateattest.Method); !ok {
		return fmt.Errorf("authzrpc: the bounded catalog does not describe %s", gateattest.Method)
	}
	ports, err := e.build(b)
	if err != nil {
		return fmt.Errorf("authzrpc: compose the %s ports: %w", gateattest.Method, err)
	}
	writer, err := gateattest.NewWriter(b.Store, b.Lease, ports)
	if err != nil {
		return fmt.Errorf("authzrpc: construct the %s writer: %w", gateattest.Method, err)
	}
	if err := b.Registry.Register(gateattest.Method, attestHandler(writer)); err != nil {
		return fmt.Errorf("authzrpc: register %s: %w", gateattest.Method, err)
	}
	e.writer = writer
	return nil
}

// Writer returns the bound writer for diagnostics, or nil before a
// successful BindHost.
func (e *AttestExtension) Writer() *gateattest.Writer {
	if e == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.writer
}

// attestHandler is the gate.attest route. The dispatcher has already
// validated params against the catalog schema, authenticated the caller
// and checked the idempotency key. The handler decodes the params strictly
// (closed members ref, epoch, statement, evidence, expect, humanPresence
// and _meta, no duplicate member, canonical integers), refuses a dry run,
// and passes the exact params bytes with the authenticated principal to the
// writer. The result is the receipt's exact bytes, so an original call and
// its replay return identical result members; Replayed only adds the
// response-level _meta.replayed flag.
func attestHandler(writer *gateattest.Writer) rpc.Handler {
	return func(ctx context.Context, call rpc.Call) (any, error) {
		req, err := gateattest.ParseRequest(call.Params, call.Meta.IdempotencyKey)
		if err != nil {
			return nil, gateattest.RefuseInvalidParams(err.Error())
		}
		if req.DryRun || call.Meta.DryRun {
			return nil, gateattest.RefuseInvalidParams("gate.attest has no dry run")
		}
		out, err := writer.Attest(ctx, call.Principal, req)
		if err != nil {
			return nil, err
		}
		return rpc.Outcome{Result: out.Result, Replayed: out.Replayed}, nil
	}
}

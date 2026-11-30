package rpc

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/service"
)

// NodeCatalogSource authenticates the ledger epoch under its active lease.
// Forwarding a Service must preserve this check even if it omits the resolver.
type NodeCatalogSource interface {
	NodeReferencesEnabled(context.Context) (bool, error)
}

// NodeReferenceService is installed by the same service that authorizes the
// eventual resource operation. Public lookups and tombstone details require
// read authority. Write-only targets are lowered privately inside that write.
type NodeReferenceService interface {
	NodeCatalogSource
	NodeReferenceAccessConfigured() bool
	ResolveNodeReference(context.Context, model.PrincipalRef, model.NodeRef, *service.AsOf) (model.Ref, error)
	ResolveScalarNodeReference(context.Context, model.PrincipalRef, string, *service.AsOf) (model.Ref, error)
}

func (s *Server) resolveScalar(ctx context.Context, c Call) (any, error) {
	var p struct {
		Value string        `json:"value"`
		AsOf  *asOfSelector `json:"asOf"`
		Meta  wire.Meta     `json:"_meta"`
	}
	if err := wire.DecodeInto(c.Params, &p); err != nil {
		return nil, err
	}
	ctx = service.WithNodeReferenceCaller(ctx, c.Meta.Project, c.Meta.Agent)
	ref, err := s.registry.nodeReferences.ResolveScalarNodeReference(ctx, c.Principal, p.Value, p.AsOf.domain())
	if err != nil {
		return nil, err
	}
	return map[string]string{"id": ref.ID}, nil
}

// NodeReferenceBatchService is supplied by domain-backed servers. A pinned
// batch may also identify an existing ordinary receipt after a slug retires.
type NodeReferenceBatchService interface {
	OpenNodeReferenceLookup(context.Context, model.PrincipalRef, *service.AsOf) (service.NodeReferenceLookup, error)
	NodeWriteReplayReceipt(context.Context, model.PrincipalRef, model.WriteMeta) (*port.NodeWriteReceipt, error)
}

func (s *Server) lowerNodeReferences(ctx context.Context, by model.PrincipalRef, d wire.MethodDesc, meta wire.Meta, params json.RawMessage, private *bool) (context.Context, json.RawMessage, error) {
	ctx = service.WithNodeReferenceCaller(ctx, meta.Project, meta.Agent)
	lookupCtx := ctx
	if wire.HasNodeWriteAddress(d.Name) {
		lookupCtx = service.WithNodeWriteMethod(ctx, d.Name, func() { *private = true })
	}
	var selectors struct {
		AsOf       *asOfSelector   `json:"asOf"`
		ToRevision *model.Revision `json:"toRevision"`
	}
	if err := json.Unmarshal(params, &selectors); err != nil {
		return ctx, nil, err
	}
	at := selectors.AsOf.domain()
	if d.Name == "history.diff" && selectors.ToRevision != nil {
		at = &service.AsOf{Revision: *selectors.ToRevision}
	}
	batcher, _ := s.registry.nodeReferences.(NodeReferenceBatchService)
	var lookup service.NodeReferenceLookup
	defer func() {
		if lookup.Close != nil {
			lookup.Close()
		}
	}()
	var retirement error
	provider, _ := s.registry.nodeReferences.(interface{ WorkflowNodeReplayAvailable() bool })
	withProvider := provider != nil && provider.WorkflowNodeReplayAvailable()
	providerMove := d.Name == "x.workflow.run.promote" || d.Name == "x.workflow.run.demote"
	lowered, err := s.registry.catalog.LowerNodeInputs(d, params, func(value string, scalar bool) (model.Ref, error) {
		ref := model.NodeRefBySlug(value)
		if batcher == nil {
			if scalar {
				return s.registry.nodeReferences.ResolveScalarNodeReference(lookupCtx, by, value, at)
			}
			return s.registry.nodeReferences.ResolveNodeReference(lookupCtx, by, ref, at)
		}
		var err error
		if lookup.Resolve == nil {
			lookup, err = batcher.OpenNodeReferenceLookup(lookupCtx, by, at)
			if err != nil {
				return model.Ref{}, err
			}
		}
		var id model.Ref
		if scalar {
			id, err = lookup.ResolveScalar(value)
		} else {
			id, err = lookup.Resolve(ref)
		}
		binding := s.registry.bindings[d.Name]
		if err == nil {
			if binding.heartbeatNodeWriter && value != id.ID {
				ctx = port.WithHeartbeatNodeAddress(ctx, port.HeartbeatNodeAddress{Slug: value, Incarnation: lookup.At.Incarnation})
			}
			return id, nil
		}
		if !binding.ordinaryNodeWriter && !binding.heartbeatNodeWriter && !(withProvider && providerMove) {
			return id, err
		}
		var refusal *model.Error
		var private *service.RetiredWriteReference
		var formerID string
		switch {
		case errors.As(err, &private):
			formerID = private.Ref.ID
		case errors.As(err, &refusal) && refusal.Data.Code == model.CodeSlugRetired:
			formerID, _ = refusal.Data.Details["id"].(string)
		default:
			return model.Ref{}, err
		}
		if formerID == "" {
			return model.Ref{}, err
		}
		if binding.heartbeatNodeWriter {
			ctx = port.WithHeartbeatNodeAddress(ctx, port.HeartbeatNodeAddress{Slug: value, Incarnation: lookup.At.Incarnation, Retirement: err})
			return model.RefByID(formerID, model.Natural64(0)), nil
		}
		if retirement == nil {
			retirement = err
		}
		return model.RefByID(formerID, model.Natural64(0)), nil
	})
	if err != nil {
		return ctx, nil, err
	}
	if retirement != nil {
		var targets struct {
			ID, From, To     model.Ref
			TargetKind, Mode string
		}
		if err := json.Unmarshal(lowered, &targets); err != nil {
			return ctx, nil, err
		}
		providerRoute := providerMove
		switch d.Name {
		case "x.workflow.invoke":
			providerRoute = targets.Mode == "ephemeral"
		case "bead.update", "bead.claim", "bead.comment", "bead.close":
			providerRoute = withProvider && strings.HasPrefix(targets.ID.ID, "workflow:")
		case "bead.link", "bead.unlink":
			providerRoute = withProvider && (strings.HasPrefix(targets.From.ID, "workflow:") || targets.TargetKind != "external" && strings.HasPrefix(targets.To.ID, "workflow:"))
		}
		if !providerRoute && s.registry.bindings[d.Name].ordinaryNodeWriter {
			receipt, err := batcher.NodeWriteReplayReceipt(ctx, by, model.WriteMeta{Method: d.Name, IdempotencyKey: meta.IdempotencyKey, Agent: meta.Agent})
			if err != nil {
				return ctx, nil, err
			}
			if receipt != nil && receipt.Incarnation == lookup.At.Incarnation {
				return port.WithNodeWriteReplay(ctx, *receipt, retirement), lowered, nil
			}
			providerRoute = withProvider && d.Name == "bead.claimNext"
		}
		if !providerRoute || !withProvider {
			return ctx, nil, retirement
		}
		ctx = port.WithWorkflowNodeReplay(ctx, lookup.At.Incarnation, retirement)
	}
	if lookup.Resolve != nil && at != nil {
		ctx = service.WithNodeHistoricalPin(ctx, *at, lookup.At)
	}
	return ctx, lowered, nil
}

// A write-only address may reach a CAS refusal or a policy adapter that
// includes the lowered immutable ID in its hint or structured details.
func (s *Server) nodeError(err error, private bool) *wire.Error {
	mapped := s.registry.catalog.MapError(err)
	if private {
		if mapped.Data.Code == "not_found" || mapped.Data.Code == string(model.CodeSlugRetired) {
			return s.registry.catalog.NewError("not_found", "node was not found", nil)
		}
		mapped.Data.Hint, mapped.Data.Details, mapped.Data.TraceID = "", nil, ""
	}
	return mapped
}

func ordinaryNodeWrite(name string) bool {
	switch name {
	case "tx.apply", "bead.create", "bead.update", "bead.claim", "bead.release", "bead.comment", "bead.close", "bead.reopen", "bead.defer", "bead.cancel", "bead.fail", "bead.link", "bead.unlink", "gate.approve", "gate.report", "bead.claimNext", "history.revert", "x.workflow.invoke":
		return true
	}
	return false
}

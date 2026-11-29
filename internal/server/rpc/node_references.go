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

// NodeReferenceService is installed by the same service that authorizes the
// eventual resource operation. It checks current read authority before
// returning a resolved ID or the canonical link of a retired slug.
type NodeReferenceService interface {
	NodeReferencesEnabled(context.Context) (bool, error)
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

func (s *Server) lowerNodeReferences(ctx context.Context, by model.PrincipalRef, d wire.MethodDesc, meta wire.Meta, params json.RawMessage) (context.Context, json.RawMessage, error) {
	ctx = service.WithNodeReferenceCaller(ctx, meta.Project, meta.Agent)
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
	var receipt *port.NodeWriteReceipt
	var retirement error
	lowered, err := s.registry.catalog.LowerNodeInputs(d, params, func(ref model.NodeRef) (model.Ref, error) {
		if batcher == nil {
			return s.registry.nodeReferences.ResolveNodeReference(ctx, by, ref, at)
		}
		var err error
		if lookup.Resolve == nil {
			lookup, err = batcher.OpenNodeReferenceLookup(ctx, by, at)
			if err != nil {
				return model.Ref{}, err
			}
		}
		id, err := lookup.Resolve(ref)
		var refusal *model.Error
		if !errors.As(err, &refusal) || refusal.Data.Code != model.CodeSlugRetired || !s.registry.bindings[d.Name].ordinaryNodeWriter {
			return id, err
		}
		if receipt == nil {
			var lookupErr error
			receipt, lookupErr = batcher.NodeWriteReplayReceipt(ctx, by, model.WriteMeta{Method: d.Name, IdempotencyKey: meta.IdempotencyKey, Agent: meta.Agent})
			if lookupErr != nil {
				return model.Ref{}, lookupErr
			}
			if receipt == nil || receipt.Incarnation != lookup.At.Incarnation {
				return model.Ref{}, err
			}
			retirement = err
		}
		formerID, ok := refusal.Data.Details["id"].(string)
		if !ok || formerID == "" {
			return model.Ref{}, err
		}
		return model.RefByID(formerID, model.Natural64(0)), nil
	})
	if err != nil {
		return ctx, nil, err
	}
	if receipt != nil {
		// Named verbs can also dispatch to the ephemeral workflow provider,
		// which owns a different receipt store. Its routes never receive an
		// ordinary Writer receipt or a retired alias as a fresh address.
		var targets struct {
			ID, From, To model.Ref
			TargetKind   string
			Mode         string
		}
		if err := json.Unmarshal(lowered, &targets); err != nil {
			return ctx, nil, err
		}
		if d.Name == "x.workflow.invoke" && targets.Mode != "permanent" || strings.HasPrefix(targets.ID.ID, "workflow:") || strings.HasPrefix(targets.From.ID, "workflow:") || targets.TargetKind != "external" && strings.HasPrefix(targets.To.ID, "workflow:") {
			return ctx, nil, retirement
		}
		ctx = port.WithNodeWriteReplay(ctx, *receipt, retirement)
	}
	if lookup.Resolve != nil && at != nil {
		ctx = service.WithNodeHistoricalPin(ctx, *at, lookup.At)
	}
	return ctx, lowered, nil
}

func ordinaryNodeWrite(name string) bool {
	switch name {
	case "tx.apply", "bead.create", "bead.update", "bead.claim", "bead.release", "bead.comment", "bead.close", "bead.reopen", "bead.defer", "bead.cancel", "bead.fail", "bead.link", "bead.unlink", "gate.approve", "gate.report", "bead.claimNext", "history.revert", "x.workflow.invoke":
		return true
	}
	return false
}

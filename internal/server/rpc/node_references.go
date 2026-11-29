package rpc

import (
	"context"
	"encoding/json"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/model"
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
	ref, err := s.registry.nodeReferences.ResolveScalarNodeReference(ctx, c.Principal, p.Value, p.AsOf.domain())
	if err != nil {
		return nil, err
	}
	return map[string]string{"id": ref.ID}, nil
}

func (s *Server) lowerNodeReferences(ctx context.Context, by model.PrincipalRef, d wire.MethodDesc, params json.RawMessage) (json.RawMessage, error) {
	var selectors struct {
		AsOf       *asOfSelector   `json:"asOf"`
		ToRevision *model.Revision `json:"toRevision"`
	}
	if err := json.Unmarshal(params, &selectors); err != nil {
		return nil, err
	}
	asOf := selectors.AsOf.domain()
	if d.Name == "history.diff" && selectors.ToRevision != nil {
		asOf = &service.AsOf{Revision: *selectors.ToRevision}
	}
	return s.registry.catalog.LowerNodeInputs(d, params, func(ref model.NodeRef) (model.Ref, error) {
		return s.registry.nodeReferences.ResolveNodeReference(ctx, by, ref, asOf)
	})
}

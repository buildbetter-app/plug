package service

import (
	"context"
	"errors"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

type NodeReferenceLookup struct {
	Resolve       func(model.NodeRef) (model.Ref, error)
	ResolveScalar func(string) (model.Ref, error)
	At            AsOf
	Close         func()
}

// WithWorkflowReadback projects a successful workflow result against a fresh
// current snapshot. Never reuse the provider image observed when lowering
// request addresses, since the write may have replaced it.
func (s *Service) WithWorkflowReadback(ctx context.Context, by model.PrincipalRef, project, agent string, projectResult func(func(model.Ref) bool)) bool {
	ctx = WithNodeReferenceCaller(ctx, project, agent)
	current, err := s.reader(ctx, by, nil)
	if err != nil {
		return false
	}
	defer current.Close()
	projectResult(func(ref model.Ref) bool {
		if ctx.Err() != nil || ref.Validate() != nil || !ref.IsID() || ref.ID == "" || !ref.Branch.IsZero() {
			return false
		}
		const runPrefix = "workflow:run/"
		if strings.HasPrefix(ref.ID, runPrefix) {
			// A run has no registry entry. The projector checks that a visible
			// current item belongs to it before requesting its point decision.
			return len(ref.ID) > len(runPrefix) && s.authorizeNodeReference(ctx, by, current, ref) == nil
		}
		resolved, err := s.lookupNode(ctx, by, current, current, ref.ID, driver.NameID, false)
		return err == nil && resolved.ID == ref.ID
	})
	meta, err := s.store.Meta(ctx)
	view := current.Snapshot()
	return err == nil && ctx.Err() == nil && s.checkActiveLease() == nil &&
		view.At != nil && *view.At == meta.Head && view.Incarnation == meta.Incarnation
}

// OpenNodeReferenceLookup pins the current authority and selected content once
// for a request with any number of named endpoints. lookupNode applies the
// normal authority binding recheck before disclosing each resolved identity.
func (s *Service) OpenNodeReferenceLookup(ctx context.Context, by model.PrincipalRef, at *AsOf) (NodeReferenceLookup, error) {
	current, err := s.reader(ctx, by, nil)
	if err != nil {
		return NodeReferenceLookup{}, err
	}
	epoch, err := s.identityVerifier.Epoch(ctx, current)
	if err != nil || epoch == nil {
		_ = current.Close()
		if err == nil {
			err = failure(model.CodeUnsupported, "node references require a published projects-as-nodes migration")
		}
		return NodeReferenceLookup{}, err
	}
	content := current
	closeReaders := func() { _ = current.Close() }
	if at != nil {
		selector := *at
		if selector.Incarnation == "" {
			selector.Incarnation = current.Snapshot().Incarnation
		}
		content, err = s.reader(ctx, by, &selector)
		if err != nil {
			closeReaders()
			return NodeReferenceLookup{}, err
		}
		closeReaders = func() { _ = content.Close(); _ = current.Close() }
		if content.Snapshot().Incarnation != current.Snapshot().Incarnation {
			closeReaders()
			return NodeReferenceLookup{}, failure("incarnation_changed", "node reference readers belong to different incarnations")
		}
	}
	return NodeReferenceLookup{At: AsOf{Revision: *content.Snapshot().At, Incarnation: content.Snapshot().Incarnation}, Close: closeReaders, ResolveScalar: func(value string) (model.Ref, error) {
		return s.lookupNode(ctx, by, current, content, value, driver.NameFree, at != nil)
	}, Resolve: func(ref model.NodeRef) (model.Ref, error) {
		if err := ref.Validate(); err != nil {
			return model.Ref{}, failure("invalid_params", err.Error())
		}
		kind := driver.NameID
		if ref.Slug != nil {
			kind = driver.NameSlug
		}
		return s.lookupNode(ctx, by, current, content, ref.Value(), kind, at != nil)
	}}, nil
}

// Directly bound RPC services use the marked request's current node policy
// for linked records as well as the addressed record. Open one fresh lookup
// only when a local endpoint actually needs a decision.
func (s *Service) nodeRelationAccess(ctx context.Context, by model.PrincipalRef) (HistoryLinkAccess, func()) {
	if _, marked := ctx.Value(nodeReferenceCallerKey{}).(*nodeReferenceCaller); !marked || s.nodeReadAccess == nil {
		return nil, func() {}
	}
	var lookup NodeReferenceLookup
	return func(_ string, ref model.Ref) (bool, error) {
			if lookup.Resolve == nil {
				var err error
				lookup, err = s.OpenNodeReferenceLookup(ctx, by, nil)
				if err != nil {
					return false, err
				}
			}
			_, err := lookup.Resolve(model.NodeRefByID(ref.ID))
			var refused *model.Error
			if errors.As(err, &refused) && refused.Data.Code == "not_found" {
				return false, nil
			}
			return err == nil, err
		}, func() {
			if lookup.Close != nil {
				lookup.Close()
			}
		}
}

type nodeHistoricalPin struct{ requested, resolved AsOf }
type nodeHistoricalPinKey struct{}

// WithNodeHistoricalPin preserves the original public selector for cursor
// validation, while the content reader subsequently opens the concrete revision
// used for all named references. Current authorization reads remain current.
func WithNodeHistoricalPin(ctx context.Context, requested, resolved AsOf) context.Context {
	return context.WithValue(ctx, nodeHistoricalPinKey{}, nodeHistoricalPin{requested, resolved})
}

// PinnedNodeAsOf returns the request-local concrete address for a matching historical selector.
func PinnedNodeAsOf(ctx context.Context, requested *AsOf) *AsOf {
	pin, ok := ctx.Value(nodeHistoricalPinKey{}).(nodeHistoricalPin)
	if !ok || requested == nil || requested.Incarnation != pin.requested.Incarnation && requested.Incarnation != pin.resolved.Incarnation {
		return requested
	}
	if requested.Instant != nil && pin.requested.Instant != nil && requested.Instant.Equal(*pin.requested.Instant) ||
		requested.Instant == nil && pin.requested.Instant == nil && requested.Revision == pin.requested.Revision {
		return &pin.resolved
	}
	return requested
}

// NodeWriteReplayReceipt restricts retired aliases to the ordinary Writer,
// whose replay path checks the request hash and reauthorizes the exact receipt.
func (s *Service) NodeWriteReplayReceipt(ctx context.Context, by model.PrincipalRef, meta model.WriteMeta) (*port.NodeWriteReceipt, error) {
	if _, ok := s.writer.(*pipeline.Writer); !ok {
		return nil, nil
	}
	entry, inc, err := s.ordinaryWriteReceipt(ctx, by, meta)
	if err != nil || entry == nil {
		return nil, err
	}
	principal, err := driver.PrincipalKey(by)
	if err != nil {
		return nil, err
	}
	agent := ""
	if by.Kind == "anonymous" {
		agent = meta.Agent
	}
	return &port.NodeWriteReceipt{Incarnation: inc, RequestHash: entry.RequestHash, Revision: entry.Commit.Revision, AttemptID: entry.AttemptID, Principal: principal, Agent: agent, Method: meta.Method, Key: meta.IdempotencyKey}, nil
}

// WorkflowNodeReplayAvailable identifies the standalone provider receipt
// owner. Imported source operations run through the ordinary Writer instead.
func (s *Service) WorkflowNodeReplayAvailable() bool {
	return !s.SourceRuntimeInstalled() && s.workflowProvider() != nil
}

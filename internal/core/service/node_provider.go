package service

import (
	"context"
	"errors"
	"sync"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	workflowplugin "github.com/buildbetter-app/plugs/plugins/workflow"
)

type nodeReferenceCaller struct {
	project, agent string
	mu             sync.Mutex
	provider       *workflowplugin.Provider
	head           driver.CoreSnapshotExpectation
	lookup         workflowplugin.ActiveItemLookup
}
type nodeReferenceCallerKey struct{}

// WithNodeReferenceCaller starts a single RPC's provider observation and
// supplies the effective project and anonymous agent label to its owner check.
// It conveys no principal and must not be retained across requests.
func WithNodeReferenceCaller(ctx context.Context, project, agent string) context.Context {
	return context.WithValue(ctx, nodeReferenceCallerKey{}, &nodeReferenceCaller{project: project, agent: agent})
}

// MarkedNodeRequest reports whether RPC selected the migrated catalog.
func MarkedNodeRequest(ctx context.Context) bool {
	_, marked := ctx.Value(nodeReferenceCallerKey{}).(*nodeReferenceCaller)
	return marked
}

func (c *nodeReferenceCaller) providerLookup(ctx context.Context, p *workflowplugin.Provider, head driver.CoreSnapshotExpectation) (workflowplugin.ActiveItemLookup, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lookup != nil {
		if c.provider != p || c.head != head {
			return nil, driver.ErrCheckpointConflict
		}
		return c.lookup, nil
	}
	lookup, err := p.ReadActiveItemLookupAt(ctx, head)
	if err != nil {
		return nil, err
	}
	c.provider, c.head, c.lookup = p, head, lookup
	return lookup, nil
}

func (s *Service) resolveProviderNode(ctx context.Context, by model.PrincipalRef, current driver.Reader, ref model.Ref, historical bool) error {
	provider := s.workflowProvider()
	if provider == nil {
		return failure("not_found", "node was not found")
	}
	caller, _ := ctx.Value(nodeReferenceCallerKey{}).(*nodeReferenceCaller)
	if caller == nil {
		caller = new(nodeReferenceCaller)
	}
	project := caller.project
	if scope := model.ScopeFromContext(ctx); project == "" && scope != nil {
		var err error
		project, err = s.ScopeWorkflowProject(ctx, by, *scope)
		if err != nil {
			return err
		}
		if project == "" {
			project = scope.ID
		}
	}
	view := current.Snapshot()
	meta, err := s.store.Meta(ctx)
	if err != nil {
		return mapped(err)
	}
	if view.At == nil || !view.Branch.IsZero() || meta.Incarnation != view.Incarnation || *view.At != meta.Head {
		return failure("write_conflict", "workflow node snapshot binding changed")
	}
	head := driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: view.Incarnation, Head: *view.At}
	lookup, err := caller.providerLookup(ctx, provider, head)
	if errors.Is(err, driver.ErrUnsupported) {
		return failure(model.CodeUnsupported, "the workflow provider has no joint snapshot reader")
	}
	if errors.Is(err, driver.ErrCheckpointConflict) {
		return failure("write_conflict", "workflow node snapshot binding changed")
	}
	if err != nil {
		return mapped(err)
	}
	if err := lookup(ctx, by, ref, workflowMeta(by, "bead.get", project, caller.agent)); err != nil {
		return mapped(err)
	}
	if historical {
		return failure(model.CodeUnsupported, "workflow items have no historical node reference view")
	}
	return s.admit(ctx, by)
}

type scopedWorkflowPointKey struct{}
type scopedWorkflowPoint struct {
	ref      model.Ref
	project  string
	imported bool
}

// ScopedWorkflowPoint supplies the selected scope route only for the item whose
// membership, active provider identity and physical partition the service checked.
func ScopedWorkflowPoint(ctx context.Context, ref model.Ref) (project string, imported, ok bool) {
	point, ok := ctx.Value(scopedWorkflowPointKey{}).(scopedWorkflowPoint)
	if !ok || !sameResolvedRef(point.ref, ref) {
		return "", false, false
	}
	return point.project, point.imported, true
}

func (s *Service) scopedWorkflowPointAccess(ctx context.Context, by model.PrincipalRef, r driver.Reader, req ReadyRequest) HistoryLinkAccess {
	active := req.scopeWorkflow.ActiveItemLookup()
	return func(partition string, ref model.Ref) (bool, error) {
		if req.readyGraph == nil || req.readyGraph.scopeCommitment == "" || !req.readyGraph.scopeMembers[ref.ID] {
			return false, nil
		}
		// A claim probe only selects candidates. The caller's write permit decides
		// whether it may claim one, so public read policy must not drop a member
		// of a scope the principal may modify without reading.
		return s.readScopedWorkflowPoint(ctx, by, r, req.Project, partition, ref, req.claimNext, func() error {
			return active(ctx, by, ref, workflowMeta(by, "bead.get", partition, req.Agent))
		})
	}
}

// readScopedWorkflowPoint applies the point policy to a certified member using
// the selected route. A nil check means the pinned report already proved owner
// visibility in the physical provider partition. A claim probe keeps every
// membership, identity, partition and owner check, and leaves the public point
// read of a provider-owned item to the write permit the claim itself must pass.
func (s *Service) readScopedWorkflowPoint(ctx context.Context, by model.PrincipalRef, r driver.Reader, project, partition string, ref model.Ref, claimProbe bool, check func() error) (bool, error) {
	if !workflowRef(ref) || !ref.Branch.IsZero() || partition == "" {
		return false, nil
	}
	names, ok := r.(driver.NameRegistryReader)
	if !ok {
		return false, failure(model.CodeUnsupported, "node registry is unavailable")
	}
	claim, err := names.NameReservation(ctx, ref.ID)
	if err != nil {
		return false, mapped(err)
	}
	if claim.Kind != driver.NameID || claim.ID != ref.ID || !claim.Retired.IsZero() {
		return false, nil
	}
	if claim.Native {
		// A durable ID retains its ordinary point-read policy on collision.
		_, err = s.lookupNode(ctx, by, r, r, ref.ID, driver.NameID, false)
	} else {
		imported := s.SourceRuntimeInstalled()
		if imported {
			if bound, found := s.SourceWorkflowProject(ref); !found || bound != partition {
				return false, nil
			}
		}
		if check != nil {
			err = check()
		}
		if err == nil && !claimProbe {
			point := scopedWorkflowPoint{ref: ref, project: project, imported: imported}
			err = s.authorizeNodeReference(context.WithValue(ctx, scopedWorkflowPointKey{}, point), by, r, ref)
		}
	}
	var denied *model.Error
	if errors.As(err, &denied) && (denied.Data.Code == "not_found" || denied.Data.Code == "forbidden") {
		return false, nil
	}
	return err == nil, err
}

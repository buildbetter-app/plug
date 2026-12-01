package authzrpc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	workflowplugin "github.com/buildbetter-app/plugs/plugins/workflow"
)

// GuardedService keeps the domain service intact while adding the read-side
// authorization boundary that the generic service intentionally does not own.
// Writes remain authorized by the same Checker installed in pipeline.Writer.
type GuardedService struct {
	delegate             rpc.Service
	markedNativeWorkflow bool
	checker              *Checker
	lease                driver.ActiveLease
	commitEmpty          func(context.Context, model.PrincipalRef, service.ClaimNextRequest, model.WriteMeta, port.ClaimNextReadyProbe) (port.WriteOutcome, error)
	claimNextPage        func(context.Context, model.PrincipalRef, service.ReadyRequest) (service.BeadPage, error)
	readyCandidates      func(context.Context, model.PrincipalRef, service.ReadyRequest, driver.Reader) ([]service.Bead, error)
}

var _ rpc.Service = (*GuardedService)(nil)

// listPostfilterCap remains the adopted cap for ordinary authorized list
// post-filtering (P84). ClaimNext never passes through this list path and is
// intentionally uncapped.
const listPostfilterCap = 20000

// Keep the guarded duplicate claimNext walk bounded when the same permitted
// candidate repeatedly exhausts the Writer's snapshot attempts. The pager
// still visits every distinct candidate; this only limits extra refetch passes.
const claimNextConflictRestartBudget = 1

func (s *GuardedService) Get(ctx context.Context, by model.PrincipalRef, req service.GetRequest) (service.GetResult, error) {
	if source, ok := s.delegate.(interface {
		SourceAddressProject(string, model.Ref) (string, bool)
		ResolveSourceAddress(context.Context, model.PrincipalRef, string, model.Ref) (model.Ref, bool, error)
	}); ok {
		if project, known := source.SourceAddressProject(req.Project, req.ID); known {
			_, snapshot, closeReader, err := s.current(ctx, nil)
			if err != nil {
				return service.GetResult{}, err
			}
			caller, err := s.checker.callerFor(ctx, by)
			if err != nil {
				closeReader()
				return service.GetResult{}, authzError(err)
			}
			authority, err := s.checker.load(ctx, snapshot, caller)
			if err != nil {
				closeReader()
				return service.GetResult{}, &model.Error{Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
			}
			allowed, err := s.sourceReadAddress(ctx, caller, authority, req.ID, project, "bead.get")
			closeReader()
			if err != nil {
				return service.GetResult{}, err
			}
			if !allowed {
				return service.GetResult{}, notFound()
			}
		}
		resolved, _, err := source.ResolveSourceAddress(ctx, by, req.Project, req.ID)
		if err != nil {
			return service.GetResult{}, err
		}
		req.ID = resolved
	}
	if workflowItemRef(req.ID) {
		return s.getWorkflow(ctx, by, req)
	}
	if batch := service.ReadBatchFromContext(ctx); batch != nil {
		allowed, handled, batchErr := batch.Resolve(ctx, by, s.AuthorizeReadBatch, model.ResourceRef{Kind: "bead", Ref: req.ID})
		if handled {
			if batchErr != nil {
				return service.GetResult{}, batchErr
			}
			if !allowed {
				return service.GetResult{}, notFound()
			}
			// The view runner already owns the pinned row and only asks this
			// callback for its authorization verdict. Avoid reopening one reader
			// per candidate after the request-local batch fence.
			return service.GetResult{}, nil
		}
	}
	allowed, err := s.checkRead(ctx, by, "bead.get", req.ID)
	if err != nil {
		return service.GetResult{}, err
	}
	if !allowed {
		return service.GetResult{}, notFound()
	}
	readCurrent := s.current
	if req.AsOf != nil && req.AsOf.Instant != nil {
		readCurrent = s.currentAsOf
	}
	content, _, closeContent, err := readCurrent(ctx, req.AsOf)
	if err != nil {
		return service.GetResult{}, err
	}
	defer closeContent()
	view := content.Snapshot()
	req.AsOf = &service.AsOf{Revision: *view.At, Incarnation: view.Incarnation}
	result, err := s.delegate.Get(ctx, by, req)
	if err != nil {
		return service.GetResult{}, err
	}
	_, current, closeCurrent, err := s.current(ctx, nil)
	if err != nil {
		return service.GetResult{}, err
	}
	defer closeCurrent()
	caller, err := s.checker.callerFor(ctx, by)
	if err != nil {
		return service.GetResult{}, authzError(err)
	}
	authority, err := s.checker.load(ctx, current, caller)
	if err != nil {
		return service.GetResult{}, hierarchyUnavailable()
	}
	parents, err := s.checker.parentProjections(ctx, caller, authority, content, []model.Ref{req.ID})
	if err != nil {
		return service.GetResult{}, err
	}
	projectBeadParent(&result.Bead, parents[req.ID.ID])
	if err := s.projectRelations(ctx, caller, authority, &result.Bead); err != nil {
		return service.GetResult{}, err
	}
	binding, err := s.checker.readAuthorityBinding(ctx, caller, authority, current)
	if err != nil {
		return service.GetResult{}, err
	}
	if err := s.checker.ValidateReadAuthorityBinding(ctx, by, binding); err != nil {
		return service.GetResult{}, err
	}
	return result, nil
}

// AuthorizeReadBatch is a count producer adapter to the existing finite read
// filter. It keeps one fresh current authority snapshot for this call, verifies
// current row existence, and fences the authority before returning decisions.
// It never loads item payload projections or retains decisions across calls.
func (s *GuardedService) AuthorizeReadBatch(ctx context.Context, by model.PrincipalRef, resources []model.ResourceRef) ([]bool, error) {
	refs := make([]model.Ref, len(resources))
	for i, resource := range resources {
		if resource.Kind != "bead" || authz.CanonicalRef(resource.Ref) != nil {
			return nil, &model.Error{Data: model.ErrorData{Code: "invalid_params", Hint: "batch read requires resolved bead references"}}
		}
		refs[i] = resource.Ref
	}
	current, snapshot, closeReader, err := s.current(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer closeReader()
	caller, err := s.checker.callerFor(ctx, by)
	if err != nil {
		return nil, authzError(err)
	}
	authority, err := s.checker.load(ctx, snapshot, caller)
	if err != nil {
		return nil, &model.Error{Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
	}
	// This is the same existing compiled read path as filterPage. Unsupported
	// compilation refuses; it never falls back to an unprotected driver count.
	template, err := s.checker.chain.Compile(authz.ListRequest{Caller: caller, Action: authz.Read, ResourceKind: authz.Bead, Method: "bead.get"})
	if err != nil {
		return nil, authzError(err)
	}
	rows, err := current.Get(ctx, refs)
	if err != nil {
		return nil, err
	}
	present := make(map[string]bool, len(rows))
	for _, row := range rows {
		if row.Kind == "bead" {
			present[row.Ref.ID] = true
		}
	}
	// Match still validates context, facts and caveats for every resource. The
	// four common dependencies join this same immutable authority snapshot once;
	// repeating their SQL observations cannot add another snapshot guarantee.
	facts := &countReadSlice{slice: authority, dependencies: [4]authz.Dependency{
		authz.ContextDependency(s.checker.chain.Namespace),
		authz.ACLDependency(s.checker.chain.Namespace),
		{Kind: "sentinel", Key: "plugins"},
		{Kind: "sentinel", Key: "ontology"},
	}}
	for _, dep := range facts.dependencies {
		if err := authority.Record(ctx, dep); err != nil {
			return nil, &model.Error{Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
		}
	}
	allowed := make([]bool, len(resources))
	for i, ref := range refs {
		// Run the caller's per-resource policy for every requested reference,
		// including absent rows. Presence only controls whether an authorized
		// result can be returned. Skipping Match for misses would let this batch
		// path classify existence before the read boundary.
		allowed[i], err = template.Match(ctx, facts, authz.Resource{Kind: authz.Bead, Ref: ref})
		if err != nil {
			return nil, authzError(err)
		}
		allowed[i] = allowed[i] && present[ref.ID]
	}
	binding, err := s.checker.readAuthorityBinding(ctx, caller, authority, snapshot)
	if err != nil {
		return nil, err
	}
	if err := s.checker.ValidateReadAuthorityBinding(ctx, by, binding); err != nil {
		return nil, err
	}
	return allowed, nil
}

// countReadSlice exists only during one batch against one current snapshot.
// It retains no effective grants or decisions. Every other dependency remains
// a real source read, and the caller's final fresh authority fence is unchanged.
type countReadSlice struct {
	*slice
	dependencies [4]authz.Dependency
}

func (s *countReadSlice) Record(ctx context.Context, dep authz.Dependency) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, recorded := range s.dependencies {
		if dep == recorded {
			return nil
		}
	}
	return s.slice.Record(ctx, dep)
}

// readySnapshotFacts uses the existing batch dependency adapter only within
// this immutable read snapshot. Register every common dependency against the
// real reader first; per-item Match and the final fresh authority fence still
// run. No effective grant, decision or cross-request state is retained.
func readySnapshotFacts(ctx context.Context, authority *slice) (*countReadSlice, error) {
	facts := &countReadSlice{slice: authority, dependencies: [4]authz.Dependency{
		authz.ContextDependency(authority.Namespace()),
		authz.ACLDependency(authority.Namespace()),
		{Kind: "sentinel", Key: "plugins"},
		{Kind: "sentinel", Key: "ontology"},
	}}
	for _, dep := range facts.dependencies {
		if err := authority.Record(ctx, dep); err != nil {
			return nil, &model.Error{Message: "authorization dependency unavailable", Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
		}
	}
	return facts, nil
}

func (s *GuardedService) Ready(ctx context.Context, by model.PrincipalRef, req service.ReadyRequest) (service.BeadPage, error) {
	if s == nil || s.delegate == nil || s.checker == nil {
		return service.BeadPage{}, &model.Error{Message: "authorization service is unavailable", Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
	}
	ctx, err := withScopeAuthority(ctx, req.Scope)
	if err != nil {
		return service.BeadPage{}, err
	}
	if req.Scope != nil && (req.Position == nil || req.Position.ScopeOrderToken != "") {
		page, _, err := s.indexedScopedReady(ctx, by, req, false)
		if !errors.Is(err, driver.ErrUnsupported) {
			return page, err
		}
		if req.Position != nil && req.Position.ScopeOrderToken != "" {
			return service.BeadPage{}, &model.Error{Data: model.ErrorData{Code: "cursor_invalid", Hint: "certified scope ready order is unavailable; restart paging"}}
		}
	}
	if page, err := s.compiledReady(ctx, by, req); !errors.Is(err, driver.ErrUnsupported) {
		return page, err
	}
	return s.readyFallback(ctx, by, req)
}

func (s *GuardedService) readyFallback(ctx context.Context, by model.PrincipalRef, req service.ReadyRequest) (service.BeadPage, error) {
	readyFilter, compiled, err := s.compiledReadyFilter(ctx, by, req.Project)
	if err != nil {
		return service.BeadPage{}, err
	}
	return s.collectReady(ctx, by, req, readyFilter, compiled)
}

func (s *GuardedService) collectReady(ctx context.Context, by model.PrincipalRef, req service.ReadyRequest, readyFilter service.ReadyAuthorizer, compiled bool) (service.BeadPage, error) {
	// Compiled finite permissions are pushed through the domain service's
	// snapshot-aware filter before pageResult. The 20,000 candidate cap remains
	// only for genuinely check-only predicates that require post-filtering.
	full := req
	full.Limit = 1000
	full.Cursor = ""
	full.Position = nil
	var page service.BeadPage
	filteredDelegate, supportsFiltered := s.delegate.(interface {
		ReadyWithFilter(context.Context, model.PrincipalRef, service.ReadyRequest, service.ReadyAuthorizer) (service.BeadPage, error)
	})
	readPage := func() (service.BeadPage, error) {
		if supportsFiltered {
			// The trusted capability also supplies complete source-order metadata
			// for the bounded check-only path, whose authorizer remains nil.
			return filteredDelegate.ReadyWithFilter(ctx, by, full, readyFilter)
		}
		candidate, err := s.delegate.Ready(ctx, by, full)
		if err == nil {
			for _, item := range candidate.Items {
				if item.Kind != "workflow.item" {
					return service.BeadPage{}, &model.Error{Message: "bound ready source is unavailable", Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
				}
			}
		}
		return candidate, err
	}
	page, err := readPage()
	if err != nil {
		return service.BeadPage{}, err
	}
	items := append([]service.Bead(nil), page.Items...)
	workflowSnapshot := page.WorkflowSnapshot
	durableSnapshot := page.AsOf
	coreMembership := page.ReadyMembership
	scopeCommitment := page.ScopeCommitment
	for page.Next != nil {
		if !compiled && len(items) >= listPostfilterCap {
			return service.BeadPage{}, postfilterCap()
		}
		position := *page.Next
		full.Position = &position
		page, err = readPage()
		if err != nil {
			return service.BeadPage{}, err
		}
		// Plain-core Ready offsets intentionally remain live. A guarded
		// aggregate cannot sign a sequence spliced across durable snapshots or
		// a same-revision no-write change to the complete core ready order.
		if page.AsOf.Incarnation != durableSnapshot.Incarnation || page.AsOf.Revision.String() != durableSnapshot.Revision.String() || page.ReadyMembership != coreMembership || page.ScopeCommitment != scopeCommitment {
			return service.BeadPage{}, &model.Error{Message: "durable ready source changed while collecting candidates; restart paging", Data: model.ErrorData{Code: "cursor_invalid"}}
		}
		if workflowSnapshot != nil && !workflowSnapshot.Equal(page.WorkflowSnapshot) {
			return service.BeadPage{}, &model.Error{Message: "workflow ready membership changed while collecting candidates", Data: model.ErrorData{Code: "cursor_invalid"}}
		}
		workflowSnapshot = page.WorkflowSnapshot
		items = append(items, page.Items...)
	}
	if !compiled && len(items) > listPostfilterCap {
		return service.BeadPage{}, postfilterCap()
	}
	page.Items = items
	page.Next = nil
	page.WorkflowSnapshot = workflowSnapshot
	return s.filterPage(ctx, by, "bead.ready", req.Project, req.Limit, req.Position, page, req.Scope)
}

func (s *GuardedService) compiledReadyFilter(ctx context.Context, by model.PrincipalRef, project string) (service.ReadyAuthorizer, bool, error) {
	_, snapshot, closeReader, err := s.current(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	caller, _, template, err := s.readyProjectFilter(ctx, by, snapshot, project, "bead.ready", authz.Read)
	closeReader()
	if errors.Is(err, authz.ErrCheckOnly) || errors.Is(err, driver.ErrUnsupported) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, authzError(err)
	}
	var authorizationRevision model.Revision
	var authorizationBound bool
	var boundIncarnation, boundRevision string
	var facts *countReadSlice
	var boundReader driver.Reader
	return func(ctx context.Context, reader driver.Reader, bead service.Bead) (bool, error) {
		view := reader.Snapshot()
		revision := "0"
		if view.At != nil {
			revision = view.At.String()
		}
		if facts == nil || !sameReadyReader(boundReader, reader) || boundIncarnation != view.Incarnation || boundRevision != revision {
			loaded, err := s.checker.load(ctx, reader, caller)
			if err != nil {
				return false, &model.Error{Message: "authorization facts unavailable", Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
			}
			if authorizationBound && authorizationRevision.String() != loaded.authorizationRevision.String() {
				return false, &model.Error{Message: "authorization facts changed while collecting ready candidates", Data: model.ErrorData{Code: "cursor_invalid"}}
			}
			authorizationRevision = loaded.authorizationRevision
			authorizationBound = true
			facts, err = readySnapshotFacts(ctx, loaded)
			if err != nil {
				return false, err
			}
			boundReader = reader
			boundIncarnation, boundRevision = view.Incarnation, revision
		}
		allowed, err := template.Match(ctx, facts, authz.Resource{Kind: authz.Bead, Ref: model.RefByID(bead.ID, model.Natural64(0))})
		if err != nil {
			return false, authzError(err)
		}
		return allowed, nil
	}, true, nil
}

// A read snapshot owns its reader lifetime, even at an unchanged revision.
// Production readers are pointer instances. Value adapters cannot prove the
// same lifetime, so they conservatively reload rather than reuse source facts.
func sameReadyReader(a, b driver.Reader) bool {
	left, right := reflect.ValueOf(a), reflect.ValueOf(b)
	return left.IsValid() && right.IsValid() && left.Kind() == reflect.Pointer && right.Kind() == reflect.Pointer && left.Type() == right.Type() && left.Pointer() == right.Pointer()
}

func (s *GuardedService) History(ctx context.Context, by model.PrincipalRef, req service.HistoryRequest) (service.BeadPage, error) {
	if s == nil || s.delegate == nil || s.checker == nil {
		return service.BeadPage{}, &model.Error{Message: "authorization service is unavailable", Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
	}
	if err := service.ValidateAsOf(req.AsOf); err != nil {
		return service.BeadPage{}, err
	}
	ctx, err := withScopeAuthority(ctx, req.Scope)
	if err != nil {
		return service.BeadPage{}, err
	}
	full := req
	// RPC validates the original selector against the signed cursor scope.
	// Position is trusted domain state; retain its concrete snapshot before
	// restarting the full postfilter walk from offset zero.
	if req.AsOf.Instant != nil && req.Position != nil {
		full.AsOf = req.Position.AsOf
	}
	full.Limit = 1000
	full.Cursor = ""
	full.Position = nil
	page, err := s.delegate.History(ctx, by, full)
	if err != nil {
		return service.BeadPage{}, err
	}
	items := append([]service.Bead(nil), page.Items...)
	for page.Next != nil {
		if len(items) >= listPostfilterCap {
			return service.BeadPage{}, postfilterCap()
		}
		position := *page.Next
		full.Position = &position
		page, err = s.delegate.History(ctx, by, full)
		if err != nil {
			return service.BeadPage{}, err
		}
		items = append(items, page.Items...)
	}
	if len(items) > listPostfilterCap {
		return service.BeadPage{}, postfilterCap()
	}
	page.Items = items
	page.Next = nil
	return s.filterPage(ctx, by, "history.query", req.Project, req.Limit, req.Position, page, req.Scope)
}

func (s *GuardedService) CreateWithOutcome(ctx context.Context, by model.PrincipalRef, req service.CreateRequest, meta model.WriteMeta) (port.WriteOutcome, error) {
	return s.delegate.CreateWithOutcome(ctx, by, req, meta)
}
func (s *GuardedService) UpdateWithOutcome(ctx context.Context, by model.PrincipalRef, req service.UpdateRequest, meta model.WriteMeta) (port.WriteOutcome, error) {
	if workflowItemRef(req.ID) && !s.sourceRuntimeInstalled() {
		return s.workflowWrite(ctx, by, meta.Project, func(ctx context.Context) (port.WriteOutcome, error) {
			return s.delegate.UpdateWithOutcome(ctx, by, req, meta)
		})
	}
	return s.delegate.UpdateWithOutcome(ctx, by, req, meta)
}
func (s *GuardedService) ApplyWithOutcome(ctx context.Context, by model.PrincipalRef, cs model.ChangeSet, meta model.WriteMeta) (port.WriteOutcome, error) {
	return s.delegate.ApplyWithOutcome(ctx, by, cs, meta)
}
func (s *GuardedService) LinkWithOutcome(ctx context.Context, by model.PrincipalRef, req service.LinkRequest, meta model.WriteMeta) (port.WriteOutcome, error) {
	kind, err := req.TargetKind.Normalized()
	if err != nil {
		return port.WriteOutcome{}, &model.Error{Data: model.ErrorData{Code: "invalid_params", Hint: err.Error()}}
	}
	if err := model.ValidateLinkTarget(kind, req.To); err != nil {
		return port.WriteOutcome{}, &model.Error{Data: model.ErrorData{Code: "invalid_params", Hint: err.Error()}}
	}
	req.TargetKind = kind
	if kind == model.LinkTargetExternal {
		return s.delegate.LinkWithOutcome(ctx, by, req, meta)
	}
	if workflowItemRef(req.From) || workflowItemRef(req.To) {
		return s.workflowWrite(ctx, by, meta.Project, func(ctx context.Context) (port.WriteOutcome, error) {
			if !workflowItemRef(req.From) {
				if allowed, err := s.checkRead(ctx, by, "bead.get", req.From); err != nil {
					return port.WriteOutcome{}, err
				} else if !allowed {
					return port.WriteOutcome{}, &model.Error{Data: model.ErrorData{Code: "forbidden"}}
				}
			}
			if !workflowItemRef(req.To) {
				if allowed, err := s.checkRead(ctx, by, "bead.get", req.To); err != nil {
					return port.WriteOutcome{}, err
				} else if !allowed {
					return port.WriteOutcome{}, &model.Error{Data: model.ErrorData{Code: "forbidden"}}
				}
			}
			return s.delegate.LinkWithOutcome(ctx, by, req, meta)
		})
	}
	return s.delegate.LinkWithOutcome(ctx, by, req, meta)
}
func (s *GuardedService) UnlinkWithOutcome(ctx context.Context, by model.PrincipalRef, req service.LinkRequest, meta model.WriteMeta) (port.WriteOutcome, error) {
	kind, err := req.TargetKind.Normalized()
	if err != nil {
		return port.WriteOutcome{}, &model.Error{Data: model.ErrorData{Code: "invalid_params", Hint: err.Error()}}
	}
	if err := model.ValidateLinkTarget(kind, req.To); err != nil {
		return port.WriteOutcome{}, &model.Error{Data: model.ErrorData{Code: "invalid_params", Hint: err.Error()}}
	}
	req.TargetKind = kind
	if kind == model.LinkTargetExternal {
		return s.delegate.UnlinkWithOutcome(ctx, by, req, meta)
	}
	if workflowItemRef(req.From) || workflowItemRef(req.To) {
		return s.workflowWrite(ctx, by, meta.Project, func(ctx context.Context) (port.WriteOutcome, error) {
			if !workflowItemRef(req.From) {
				if allowed, err := s.checkRead(ctx, by, "bead.get", req.From); err != nil {
					return port.WriteOutcome{}, err
				} else if !allowed {
					return port.WriteOutcome{}, &model.Error{Data: model.ErrorData{Code: "forbidden"}}
				}
			}
			if !workflowItemRef(req.To) {
				if allowed, err := s.checkRead(ctx, by, "bead.get", req.To); err != nil {
					return port.WriteOutcome{}, err
				} else if !allowed {
					return port.WriteOutcome{}, &model.Error{Data: model.ErrorData{Code: "forbidden"}}
				}
			}
			return s.delegate.UnlinkWithOutcome(ctx, by, req, meta)
		})
	}
	return s.delegate.UnlinkWithOutcome(ctx, by, req, meta)
}
func (s *GuardedService) ClaimWithOutcome(ctx context.Context, by model.PrincipalRef, req service.ClaimRequest, meta model.WriteMeta) (port.WriteOutcome, error) {
	ctx, err := withScopeAuthority(ctx, req.Scope)
	if err != nil {
		return port.WriteOutcome{}, err
	}
	if workflowItemRef(req.ID) && !s.sourceRuntimeInstalled() {
		return s.workflowWrite(ctx, by, meta.Project, func(ctx context.Context) (port.WriteOutcome, error) {
			return s.delegate.ClaimWithOutcome(ctx, by, req, meta)
		})
	}
	return s.delegate.ClaimWithOutcome(ctx, by, req, meta)
}

func (s *GuardedService) ScopeWorkflowProject(ctx context.Context, by model.PrincipalRef, scope model.ScopeSelector) (string, error) {
	r, _, closeReader, err := s.current(ctx, nil)
	if err != nil {
		return "", err
	}
	defer closeReader()
	method := driver.PublicationMethod(ctx)
	if method == "" || method == "bead.get" || method == "bead.ready" {
		return s.ResolveScopeOverlay(ctx, by, r, scope)
	}
	return s.workflowPartitionAt(ctx, r, scope)
}

func (s *GuardedService) CheckScopeAccess(ctx context.Context, by model.PrincipalRef, scope model.ScopeSelector) error {
	r, _, closeReader, err := s.current(ctx, nil)
	if err != nil {
		return err
	}
	defer closeReader()
	_, err = s.ResolveScopeOverlay(ctx, by, r, scope)
	return err
}

func (s *GuardedService) WorkflowInvoke(ctx context.Context, by model.PrincipalRef, req workflowplugin.InvokeRequest, meta model.WriteMeta) (workflowplugin.InvokeResult, error) {
	workflow, ok := s.delegate.(rpc.WorkflowService)
	if !ok {
		return workflowplugin.InvokeResult{}, &model.Error{Data: model.ErrorData{Code: "method_not_found"}}
	}
	scope, err := model.EffectiveScope(ctx, meta.Scope)
	if err != nil {
		return workflowplugin.InvokeResult{}, err
	}
	if scope != nil {
		meta.Scope = scope
		ctx, err = s.bindWorkflowScopeAuthority(model.WithScope(ctx, *scope), by, *scope, req.Project)
		if err != nil {
			return workflowplugin.InvokeResult{}, err
		}
		return workflow.WorkflowInvoke(ctx, by, req, meta)
	}
	if req.Mode != "ephemeral" {
		// Permanent invocations use the ordinary Writer's transactional policy.
		return workflow.WorkflowInvoke(ctx, by, req, meta)
	}
	binding, err := s.workflowModifyAuthority(ctx, by, req.Project)
	if err != nil {
		return workflowplugin.InvokeResult{}, err
	}
	out, err := workflow.WorkflowInvoke(ctx, by, req, meta)
	if err != nil {
		return workflowplugin.InvokeResult{}, err
	}
	if service.MarkedNodeRequest(ctx) {
		return out, nil
	}
	if err := s.checker.ValidateReadAuthorityBinding(ctx, by, binding); err != nil {
		return workflowplugin.InvokeResult{}, err
	}
	return out, nil
}

func workflowItemRef(ref model.Ref) bool {
	return ref.IsID() && strings.HasPrefix(ref.ID, workflowplugin.ItemPrefix)
}

func withScopeAuthority(ctx context.Context, scope *service.ScopeSelector) (context.Context, error) {
	effective, err := model.EffectiveScope(ctx, scope.Model())
	if err != nil || effective == nil {
		return ctx, err
	}
	return model.WithScope(ctx, *effective), nil
}

// ClaimNextWithOutcome keeps queue candidates visible to an Agent by applying
// the modify permit to each ready bead. Guarded Ready intentionally uses read
// authorization and therefore cannot be reused for this write operation.
func (s *GuardedService) ClaimNextWithOutcome(ctx context.Context, by model.PrincipalRef, req service.ClaimNextRequest, meta model.WriteMeta) (*port.WriteOutcome, error) {
	if s == nil || s.delegate == nil || s.checker == nil {
		return nil, &model.Error{Message: "authorization service is unavailable", Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
	}
	if _, _, restricted := port.NodeWriteReplay(ctx); restricted {
		// An ordinary receipt was already observed. The domain Writer must
		// reauthorize and compare it; no workflow or live queue fallback.
		return s.delegate.ClaimNextWithOutcome(ctx, by, req, meta)
	}
	scope, err := model.EffectiveScope(ctx, req.Scope.Model())
	if err != nil {
		return nil, err
	}
	if scope != nil {
		ctx = model.WithScope(ctx, *scope)
	}
	scope, err = model.EffectiveScope(ctx, meta.Scope)
	if err != nil {
		return nil, err
	}
	if scope != nil {
		if req.Scope == nil {
			req.Scope = service.ScopeFromSelector(scope)
		}
		meta.Scope = scope
		ctx = model.WithScope(ctx, *scope)
	}
	identity, err := service.ClaimNextRequestIdentity(req)
	if err != nil {
		return nil, &model.Error{Data: model.ErrorData{Code: "invalid_params", Hint: "invalid claimNext selector"}}
	}
	meta.ClaimNextIdentity = identity
	meta.Method = "bead.claimNext"
	meta.Project = req.Project
	selectionSeed := service.ClaimNextSelectionSeed(identity, meta.IdempotencyKey)
	if by.Kind != "anonymous" {
		meta.AgentLabel = ""
	} else if meta.AgentLabel == "" {
		meta.AgentLabel = meta.Agent
	}
	_, providerReplay := port.WorkflowNodeReplay(ctx)
	if meta.IdempotencyKey != "" && providerReplay == nil {
		principal, err := driver.PrincipalKey(by)
		if err != nil {
			return nil, &model.Error{Data: model.ErrorData{Code: "invalid_params"}}
		}
		reader, _, closeReader, err := s.current(ctx, nil)
		if err != nil {
			return nil, err
		}
		entry, lookupErr := reader.IdempotencyByKey(ctx, principal, meta.AgentLabel, "bead.claimNext", meta.IdempotencyKey)
		if lookupErr != nil {
			closeReader()
			return nil, lookupErr
		}
		closeReader()
		if entry != nil {
			// Let the shared domain replay path perform the request-hash check
			// before current authorization. A selector change must be reported as
			// idempotency_key_reused, while an equal receipt is reauthorized by the
			// installed Writer checker.
			return s.delegate.ClaimNextWithOutcome(ctx, by, req, meta)
		}
	}
	if workflow, ok := s.delegate.(rpc.WorkflowClaimNextService); ok {
		markedProvider := service.MarkedNodeRequest(ctx) && s.WorkflowNodeReplayAvailable()
		var replayAuthorityErr error
		if markedProvider {
			// A receipt hit needs the project permit in effect at entry to
			// the provider. A miss must leave the live core queue path open.
			_, replayAuthorityErr = s.workflowModifyAuthority(ctx, by, req.Project)
			if replayAuthorityErr != nil {
				// A provider miss can still lead to an authorized ordinary
				// claim. Keep the receipt probe and any queue reads read-only.
				ctx = workflowplugin.WithoutReceiptCleanup(ctx)
			}
		}
		out, replayed, replayErr := workflow.ReplayWorkflowClaimNext(ctx, by, req, meta)
		if replayErr != nil {
			return nil, replayErr
		}
		if replayed {
			if markedProvider {
				if replayAuthorityErr != nil {
					return nil, replayAuthorityErr
				}
				return out, nil
			}
			binding, err := s.workflowModifyAuthority(ctx, by, req.Project)
			if err != nil {
				return nil, err
			}
			if err := s.checker.ValidateReadAuthorityBinding(ctx, by, binding); err != nil {
				return nil, err
			}
			return out, nil
		}
	}
	if providerReplay != nil {
		return nil, providerReplay
	}
	position := (*service.PagePosition)(nil)
	fresh := false
	exhausted := map[string]error{}
	var exhaustedConflict error
	repeatedConflictThisPass := false
	conflictRestarts := 0
	for {
		agent := ""
		if req.Scope != nil {
			agent = meta.Agent
		}
		page, err := s.claimPage(ctx, by, service.ReadyRequest{Agent: agent, Project: req.Project, Scope: req.Scope, ScopeBudget: req.ScopeBudget, ViewID: req.ViewID, Filter: req.Filter, Limit: 1000, Position: position, ClaimNextSeed: selectionSeed})
		if err != nil {
			return nil, err
		}
		if req.Scope != nil && page.ScopeCommitment == "" {
			return nil, &model.Error{Message: "typed claim page has no membership commitment", Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
		}
		for offset := 0; offset < len(page.Items); {
			candidate, err := s.nextClaimNextCandidate(ctx, by, req, page, offset)
			if err != nil {
				return nil, err
			}
			if candidate == len(page.Items) {
				break
			}
			bead := page.Items[candidate]
			offset = candidate + 1
			ref := model.RefByID(bead.ID, model.Natural64(0))
			if workflowItemRef(ref) {
				candidateMeta := meta
				candidateMeta.Method = "bead.claimNext"
				out, claimErr := s.ClaimWithOutcome(ctx, by, service.ClaimRequest{ID: ref, Scope: req.Scope, ScopeBudget: req.ScopeBudget, ScopeCommitment: page.ScopeCommitment}, candidateMeta)
				if claimErr == nil {
					return &out, nil
				}
				if !claimNextRace(claimErr) {
					return nil, claimErr
				}
				continue
			}
			candidateMeta := meta
			candidateMeta.Method = "bead.claimNext"
			out, claimErr := s.delegate.ClaimWithOutcome(ctx, by, service.ClaimRequest{ID: ref, Scope: req.Scope, ScopeBudget: req.ScopeBudget, ScopeCommitment: page.ScopeCommitment}, candidateMeta)
			if claimErr == nil {
				return &out, nil
			}
			if !claimNextRace(claimErr) {
				return nil, claimErr
			}
			if claimNextCandidateConflict(claimErr) {
				if _, seen := exhausted[bead.ID]; seen {
					repeatedConflictThisPass = true
				} else {
					exhausted[bead.ID] = claimErr
					if exhaustedConflict == nil {
						exhaustedConflict = claimErr
					}
				}
			}
		}
		if page.Next == nil {
			if !fresh {
				fresh = true
				position = nil
				repeatedConflictThisPass = false
				continue
			}
			if s.commitEmpty == nil {
				return nil, &model.Error{Message: "authorization service is unavailable", Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
			}
			// The provider may select a workflow item after the final live page.
			// Apply the same current project permit before entering that seam.
			binding, err := s.workflowModifyAuthority(ctx, by, req.Project)
			if err != nil {
				return nil, err
			}
			meta.ScopeCommitment = page.ScopeCommitment
			proof := new(claimNextProbeAuthority)
			writeCtx := context.WithValue(ctx, claimNextProbeKey{}, proof)
			out, err := s.commitEmpty(writeCtx, by, req, meta, s.claimNextReadyProbe(by, req, page.ScopeCommitment, proof))
			if err != nil {
				if errors.Is(err, port.ErrClaimNextReady) {
					if repeatedConflictThisPass {
						if conflictRestarts >= claimNextConflictRestartBudget {
							return nil, exhaustedConflict
						}
						conflictRestarts++
					}
					repeatedConflictThisPass = false
					fresh = false
					position = nil
					continue
				}
				return nil, err
			}
			if out.Commit.Revision.IsZero() && !service.MarkedNodeRequest(ctx) {
				// Provider results do not advance the core head. Marked
				// provider results use RPC point readback. Core null commits
				// use the Writer's own transactional policy guard.
				if err := s.checker.ValidateReadAuthorityBinding(ctx, by, binding); err != nil {
					return nil, err
				}
			}
			if len(out.Commit.Results) == 0 {
				out.NullResult = true
			}
			return &out, nil
		}
		position = page.Next
	}
}

// nextClaimNextCandidate reuses one authenticated facts binding while walking
// a ready page. The selected candidate is still reauthorized by Writer after
// this snapshot is closed, so the batch is a performance optimization only.
func (s *GuardedService) nextClaimNextCandidate(ctx context.Context, by model.PrincipalRef, req service.ClaimNextRequest, page service.BeadPage, start int) (int, error) {
	ctx, err := withScopeAuthority(ctx, req.Scope)
	if err != nil {
		return 0, err
	}
	var binding *BoundAuthorization
	for i := start; i < len(page.Items); i++ {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		item := page.Items[i]
		if req.Scope == nil && workflowItemRef(model.RefByID(item.ID, "0")) {
			// Keep the existing unscoped routing. The provider and guarded write
			// apply their own authorization before publication or replay.
			return i, nil
		}
		if binding == nil {
			_, snapshot, closeSnapshot, err := s.current(ctx, &page.AsOf)
			if err != nil {
				return 0, err
			}
			defer closeSnapshot()
			binding, err = s.checker.BindAuthorization(ctx, snapshot, by, authz.Modify, authz.Bead, "bead.claimNext")
			if err != nil {
				return 0, err
			}
		}
		allowed, err := s.claimMemberAllowed(ctx, binding, req, item)
		if err != nil {
			return 0, err
		}
		if allowed {
			return i, nil
		}
	}
	return len(page.Items), nil
}

// Live and terminal queue selection evaluate the same method and concrete
// resource. The caller has already selected the item through certified
// membership on the immutable snapshot that supplies these policy facts.
func (s *GuardedService) claimMemberAllowed(ctx context.Context, binding *BoundAuthorization, req service.ClaimNextRequest, item service.Bead) (bool, error) {
	ref := model.RefByID(item.ID, "0")
	if req.Scope != nil && workflowItemRef(ref) {
		if s.sourceRuntimeInstalled() {
			return s.sourceAccessInScope(ctx, binding.request.Request().Caller, binding.slice, ref, item.Project, req.Project, authz.Modify, "bead.claimNext")
		}
		if binding.slice.scopes == nil {
			// Before migration the native provider still uses its legacy project permit.
			return true, nil
		}
		if binding.slice.selected == nil || item.Project == "" {
			return false, nil
		}
		if member, err := binding.slice.providerMember(ctx, ref, item.Project); err != nil || !member {
			return false, err
		}
	}
	if req.Scope == nil || binding.slice.scopes != nil {
		allowed, err := binding.Check(ctx, []model.Ref{ref})
		if err != nil {
			return false, err
		}
		return allowed[0], nil
	}
	facts := claimMemberFacts(binding.slice, binding.slice, ref, req.Project)
	checks := binding.request.Checks([]authz.Resource{{Kind: authz.Bead, Ref: ref}})
	decisions, err := s.checker.chain.CheckPrepared(ctx, facts, checks)
	if err != nil {
		return false, authzError(err)
	}
	if len(decisions) != 1 {
		return false, &model.Error{Message: "authorization returned an invalid decision set", Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
	}
	return decisions[0].Effect == authz.Allow, nil
}

func (s *GuardedService) claimPage(ctx context.Context, by model.PrincipalRef, req service.ReadyRequest) (service.BeadPage, error) {
	if s.claimNextPage != nil {
		return s.claimNextPage(ctx, by, req)
	}
	return s.delegate.Ready(ctx, by, req)
}

type claimNextProbeKey struct{}

// The Writer's authorizer fills this per attempt after admitting the queue.
// The storage-locked probe must never reload facts.
type claimNextProbeAuthority struct {
	binding *BoundAuthorization
	view    driver.View
}

// claimNextReadyProbe evaluates readiness on the locked graph and candidate
// Modify against the Writer's tracked authority from that same graph Head.
func (s *GuardedService) claimNextReadyProbe(by model.PrincipalRef, req service.ClaimNextRequest, commitment string, proof *claimNextProbeAuthority) port.ClaimNextReadyProbe {
	return func(ctx context.Context, reader driver.Reader) (bool, error) {
		ctx, err := withScopeAuthority(ctx, req.Scope)
		if err != nil {
			return false, err
		}
		if s.readyCandidates == nil {
			return false, &model.Error{Message: "authorization service is unavailable", Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
		}
		binding := proof.binding
		if binding != nil {
			current := reader.Snapshot()
			if current.At == nil || proof.view.At == nil || *current.At != *proof.view.At ||
				current.Incarnation != proof.view.Incarnation || current.Branch != proof.view.Branch {
				return false, port.ErrClaimNextReady
			}
		} else if req.Scope != nil {
			return false, hierarchyUnavailable()
		}
		items, err := s.readyCandidates(ctx, by, service.ReadyRequest{Project: req.Project, Scope: req.Scope, ScopeBudget: req.ScopeBudget, ScopeCommitment: commitment, ViewID: req.ViewID, Filter: req.Filter}, reader)
		if err != nil {
			return false, err
		}
		if len(items) == 0 {
			return false, nil
		}
		if binding == nil {
			return false, hierarchyUnavailable()
		}
		for _, bead := range items {
			allowed, err := s.claimMemberAllowed(ctx, binding, req, bead)
			if err != nil {
				return false, err
			}
			if allowed {
				return true, nil
			}
		}
		return false, nil
	}
}

func claimNextRace(err error) bool {
	// The refusal of a retained receipt's scope proof is this request's answer. It
	// is never a candidate that lost a race, whatever its code. The core service
	// classifies the same way; keep the two together.
	if pipeline.IsScopeReplayRefusal(err) {
		return false
	}
	var value *model.Error
	if !errors.As(err, &value) {
		return false
	}
	switch value.Data.Code {
	case "forbidden", "not_found", "precondition_failed", "ontology_guard_failed":
		return true
	case "busy":
		// A live lease on this candidate is an ordinary queue race. Store
		// admission timeouts, global lease loss and other busy errors must
		// propagate instead of becoming a false terminal null.
		return value.Message == "bead already has a live claim"
	case "write_conflict":
		// A selected candidate can exhaust the writer's bounded snapshot
		// retries while the queue is contended. Advance to the next candidate;
		// other/global write failures retain their typed error.
		return claimNextCandidateConflict(value)
	default:
		return false
	}
}

func claimNextCandidateConflict(err error) bool {
	var value *model.Error
	if !errors.As(err, &value) || value.Data.Code != "write_conflict" {
		return false
	}
	return value.Message == "snapshot changed during all four write attempts" || value.Data.Hint == "snapshot changed during all four write attempts"
}
func (s *GuardedService) CommentWithOutcome(ctx context.Context, by model.PrincipalRef, req service.CommentRequest, meta model.WriteMeta) (port.WriteOutcome, error) {
	if workflowItemRef(req.ID) && !s.sourceRuntimeInstalled() {
		return s.workflowItemWrite(ctx, by, req.ID, meta, func(ctx context.Context, meta model.WriteMeta) (port.WriteOutcome, error) {
			return s.delegate.CommentWithOutcome(ctx, by, req, meta)
		})
	}
	return s.delegate.CommentWithOutcome(ctx, by, req, meta)
}
func (s *GuardedService) CloseWithOutcome(ctx context.Context, by model.PrincipalRef, req service.CloseRequest, meta model.WriteMeta) (port.WriteOutcome, error) {
	if workflowItemRef(req.ID) && !s.sourceRuntimeInstalled() {
		return s.workflowItemWrite(ctx, by, req.ID, meta, func(ctx context.Context, meta model.WriteMeta) (port.WriteOutcome, error) {
			return s.delegate.CloseWithOutcome(ctx, by, req, meta)
		})
	}
	return s.delegate.CloseWithOutcome(ctx, by, req, meta)
}
func (s *GuardedService) ReopenWithOutcome(ctx context.Context, by model.PrincipalRef, req service.ReopenRequest, meta model.WriteMeta) (port.WriteOutcome, error) {
	return s.delegate.ReopenWithOutcome(ctx, by, req, meta)
}
func (s *GuardedService) DeferWithOutcome(ctx context.Context, by model.PrincipalRef, req service.DeferRequest, meta model.WriteMeta) (port.WriteOutcome, error) {
	return s.delegate.DeferWithOutcome(ctx, by, req, meta)
}
func (s *GuardedService) CancelWithOutcome(ctx context.Context, by model.PrincipalRef, req service.CancelRequest, meta model.WriteMeta) (port.WriteOutcome, error) {
	return s.delegate.CancelWithOutcome(ctx, by, req, meta)
}
func (s *GuardedService) FailWithOutcome(ctx context.Context, by model.PrincipalRef, req service.FailRequest, meta model.WriteMeta) (port.WriteOutcome, error) {
	return s.delegate.FailWithOutcome(ctx, by, req, meta)
}

func (s *GuardedService) checkRead(ctx context.Context, by model.PrincipalRef, method string, ref model.Ref) (bool, error) {
	_, snapshot, closeReader, err := s.current(ctx, nil)
	if err != nil {
		return false, err
	}
	defer closeReader()
	return s.checker.readDecision(ctx, snapshot, by, method, ref)
}

func (s *GuardedService) current(ctx context.Context, asOf *service.AsOf) (driver.Reader, Snapshot, func(), error) {
	asOf = service.PinnedNodeAsOf(ctx, asOf)
	if s == nil || s.checker == nil || s.checker.store == nil || s.lease == nil {
		return nil, nil, func() {}, errors.New("authorization store is unavailable")
	}
	// Authorization and idempotency reads can precede the domain service's
	// lease guard. Fence them before touching storage after lease loss too.
	select {
	case <-s.lease.Lost():
		return nil, nil, func() {}, &model.Error{Data: model.ErrorData{Code: "busy", Retryable: true, Hint: "active storage lease was lost"}}
	default:
	}
	meta, err := s.checker.store.Meta(ctx)
	if err != nil {
		return nil, nil, func() {}, err
	}
	view := driver.View{Incarnation: meta.Incarnation}
	if asOf != nil {
		if err := asOf.Revision.Validate(); err != nil {
			return nil, nil, func() {}, &model.Error{Message: "invalid asOf revision", Data: model.ErrorData{Code: "invalid_params"}}
		}
		view.At = &asOf.Revision
		if asOf.Incarnation != "" {
			view.Incarnation = asOf.Incarnation
		}
	}
	reader, err := s.checker.store.Read(ctx, view)
	if err != nil {
		return nil, nil, func() {}, err
	}
	return reader, reader, func() { _ = reader.Close() }, nil
}

func (s *GuardedService) filterPage(ctx context.Context, by model.PrincipalRef, method, project string, limit int, position *service.PagePosition, page service.BeadPage, scope *service.ScopeSelector) (service.BeadPage, error) {
	if scope != nil && page.ScopeCommitment == "" {
		return service.BeadPage{}, &model.Error{Message: "typed page is missing its membership commitment", Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
	}
	if position != nil && position.ScopeCommitment != page.ScopeCommitment {
		return service.BeadPage{}, &model.Error{Data: model.ErrorData{Code: "cursor_invalid", Hint: "typed scope membership changed; restart paging"}}
	}
	if method == "bead.ready" && (!page.WorkflowSnapshot.Valid() || (position != nil && (position.Workflow || !position.WorkflowSnapshot.Equal(page.WorkflowSnapshot)))) {
		return service.BeadPage{}, &model.Error{Message: "workflow ready snapshot changed since cursor issuance; restart paging", Data: model.ErrorData{Code: "cursor_invalid"}}
	}
	// Historical and current content both use current authority. Only content
	// membership and parent relationships remain pinned to the returned page.
	_, snapshot, closeReader, err := s.current(ctx, nil)
	if err != nil {
		return service.BeadPage{}, err
	}
	defer closeReader()
	caller, err := s.checker.callerFor(ctx, by)
	if err != nil {
		return service.BeadPage{}, authzError(err)
	}
	authorization, err := s.checker.load(ctx, snapshot, caller)
	if err != nil {
		return service.BeadPage{}, &model.Error{Message: "authorization facts unavailable", Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
	}
	if position != nil && (!position.AuthorizationBound || !authorization.authorizationBound || position.AuthorizationRevision.String() != authorization.authorizationRevision.String()) {
		return service.BeadPage{}, &model.Error{Message: "authorization facts changed since cursor issuance", Data: model.ErrorData{Code: "cursor_invalid"}}
	}
	var facts authz.Slice = authorization
	if method == "bead.ready" {
		facts, err = readySnapshotFacts(ctx, authorization)
		if err != nil {
			return service.BeadPage{}, err
		}
	}
	// History visibility is current bead read authorization; fixed CP7's
	// history resource does not create a second permission vocabulary.
	resourceKind := authz.Bead
	compiledMethod := method
	if method == "history.query" {
		compiledMethod = "bead.get"
	}
	template, err := s.checker.chain.Compile(authz.ListRequest{Caller: caller, Action: authz.Read, ResourceKind: resourceKind, Method: compiledMethod})
	checkOnly := method == "bead.ready" && errors.Is(err, authz.ErrCheckOnly)
	if err != nil && !checkOnly {
		return service.BeadPage{}, authzError(err)
	}
	filtered := make([]service.Bead, 0, len(page.Items))
	workflowChecked, workflowAllowed := false, false
	for _, bead := range page.Items {
		if bead.Kind == "workflow.item" {
			if method != "bead.ready" || scope == nil && bead.Project != project {
				continue
			}
			allowed := false
			if scope != nil || s.sourceRuntimeInstalled() {
				// Scoped reads prove the physical endpoint and its current membership;
				// imported items also require a per-item grant, not a native project permit.
				allowed, err = s.workflowMemberRead(ctx, caller, authorization, model.RefByID(bead.ID, model.Natural64(0)), bead.Project, project, method)
			} else {
				if !workflowChecked {
					workflowAllowed, err = s.checker.workflowRead(ctx, caller, authorization, method, project)
					workflowChecked = true
				}
				allowed = workflowAllowed
			}
			if err != nil {
				return service.BeadPage{}, err
			}
			if allowed {
				filtered = append(filtered, bead)
			}
			continue
		}
		resource := authz.Resource{Kind: authz.Bead, Ref: model.RefByID(bead.ID, model.Natural64(0))}
		var ok bool
		if checkOnly {
			// Ready already refused an over-cap unfiltered set atomically. A
			// genuine under-cap check-only predicate must now run the complete
			// installed chain rather than attempt the unavailable compiler again.
			decisions, checkErr := s.checker.chain.Check(ctx, facts, []authz.CheckRequest{{Caller: caller, Action: authz.Read, Resource: resource, Method: compiledMethod}})
			err = checkErr
			if err == nil && len(decisions) != 1 {
				return service.BeadPage{}, &model.Error{Message: "invalid authorization result cardinality", Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
			}
			ok = err == nil && decisions[0].Effect == authz.Allow
		} else {
			ok, err = template.Match(ctx, facts, resource)
		}
		if err != nil {
			return service.BeadPage{}, authzError(err)
		}
		if ok {
			filtered = append(filtered, bead)
		}
	}
	membership := ""
	if method == "bead.ready" {
		// New finite compiled Ready pages use the versioned semantic
		// commitment. Check-only pages and continuations carrying an older
		// unprefixed digest stay on the legacy verifier for compatibility.
		useV2 := !checkOnly && (position == nil || strings.HasPrefix(position.ReadyMembership, "v2:"))
		if useV2 {
			membership, err = readyMembershipV2(filtered)
			if err != nil {
				return service.BeadPage{}, &model.Error{Message: "ready membership commitment failed", Data: model.ErrorData{Code: "internal_error"}}
			}
		} else {
			membership = readyMembershipDigest(filtered)
		}
	}
	if method == "bead.ready" && position != nil && position.ReadyMembership != membership {
		return service.BeadPage{}, &model.Error{Message: "ready membership changed since cursor issuance; restart paging", Data: model.ErrorData{Code: "cursor_invalid"}}
	}
	if limit == 0 {
		limit = 100
	}
	if limit < 1 || limit > 1000 {
		return service.BeadPage{}, &model.Error{Message: "limit outside 1..1000", Data: model.ErrorData{Code: "invalid_params"}}
	}
	offset := 0
	if position != nil {
		if position.Offset < 0 || position.Offset > len(filtered) || position.AsOf.Incarnation != page.AsOf.Incarnation {
			return service.BeadPage{}, &model.Error{Message: "page position does not match authorized snapshot", Data: model.ErrorData{Code: "cursor_invalid"}}
		}
		if method == "history.query" && position.AsOf.Revision.String() != page.AsOf.Revision.String() {
			return service.BeadPage{}, &model.Error{Message: "history page does not match requested asOf", Data: model.ErrorData{Code: "cursor_invalid"}}
		}
		offset = position.Offset
	}
	end := offset + limit
	if end > len(filtered) {
		end = len(filtered)
	}
	out := service.BeadPage{Items: append([]service.Bead(nil), filtered[offset:end]...), AsOf: page.AsOf, ScopeCommitment: page.ScopeCommitment}
	if method == "bead.ready" {
		out.WorkflowSnapshot = page.WorkflowSnapshot
		out.ReadyMembership = membership
	}
	content, _, closeContent, err := s.current(ctx, &page.AsOf)
	if err != nil {
		return service.BeadPage{}, err
	}
	defer closeContent()
	if err := s.projectPageItems(ctx, caller, authorization, content, out.Items); err != nil {
		return service.BeadPage{}, err
	}
	if end < len(filtered) {
		out.Next = &service.PagePosition{
			Offset: end, AsOf: page.AsOf,
			AuthorizationRevision: authorization.authorizationRevision,
			AuthorizationBound:    authorization.authorizationBound,
			ScopeCommitment:       page.ScopeCommitment,
		}
		if method == "bead.ready" {
			out.Next.WorkflowSnapshot = page.WorkflowSnapshot
			out.Next.ReadyMembership = membership
		}
	}
	binding, err := s.checker.readAuthorityBinding(ctx, caller, authorization, snapshot)
	if err != nil {
		return service.BeadPage{}, err
	}
	if err := s.checker.ValidateReadAuthorityBinding(ctx, by, binding); err != nil {
		return service.BeadPage{}, err
	}
	return out, nil
}

// projectPageItems uses the ordinary point policy for parent and relation
// disclosure, independent of how the page's member set was selected.
func (s *GuardedService) projectPageItems(ctx context.Context, caller authz.Caller, authority *slice, content driver.Reader, items []service.Bead) error {
	refs := make([]model.Ref, 0, len(items))
	for _, bead := range items {
		if bead.Kind != "workflow.item" {
			refs = append(refs, model.RefByID(bead.ID, model.Natural64(0)))
		}
	}
	parents, err := s.checker.parentProjections(ctx, caller, authority, content, refs)
	if err != nil {
		return err
	}
	for i := range items {
		if items[i].Kind != "workflow.item" {
			projectBeadParent(&items[i], parents[items[i].ID])
		}
		if err := s.projectRelations(ctx, caller, authority, &items[i]); err != nil {
			return err
		}
	}
	return nil
}

// readyMembershipDigest is the signed binding for a guarded aggregate page.
// It covers the complete authorized order, so a core row leaving Ready or
// changing priority cannot make a later workflow offset skip an item.
func readyMembershipDigest(items []service.Bead) string {
	h := sha256.New()
	for _, item := range items {
		encoded, err := json.Marshal(struct {
			ID            string         `json:"id"`
			Type          string         `json:"type"`
			Project       string         `json:"project"`
			Status        string         `json:"status"`
			Revision      model.Revision `json:"revision"`
			Fields        map[string]any `json:"fields,omitempty"`
			Plane         string         `json:"plane,omitempty"`
			Kind          string         `json:"kind,omitempty"`
			Plugin        string         `json:"plugin,omitempty"`
			WorkflowRunID string         `json:"workflowRunId,omitempty"`
		}{item.ID, item.Type, item.Project, item.Status, item.Revision, item.Fields, item.Plane, item.Kind, item.Plugin, item.WorkflowRunID})
		if err != nil {
			encoded = []byte(fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%s", item.ID, item.Type, item.Project, item.Status, item.Revision.String()))
		}
		var size [8]byte
		size[0] = byte(len(encoded) >> 56)
		size[1] = byte(len(encoded) >> 48)
		size[2] = byte(len(encoded) >> 40)
		size[3] = byte(len(encoded) >> 32)
		size[4] = byte(len(encoded) >> 24)
		size[5] = byte(len(encoded) >> 16)
		size[6] = byte(len(encoded) >> 8)
		size[7] = byte(len(encoded))
		_, _ = h.Write(size[:])
		_, _ = h.Write(encoded)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func postfilterCap() error {
	return &model.Error{Message: "authorization post-filter candidate cap exceeded", Data: model.ErrorData{Code: "authz_postfilter_cap"}}
}

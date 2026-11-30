package service

import (
	"context"
	"errors"
	"slices"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/scopeclosure"
	"github.com/buildbetter-app/plugs/internal/core/scopecoverage"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/core/scopeprojection"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// NodeReadAccess authorizes disclosure of an immutable ID under current policy,
// even when the spelling was resolved at a historical revision. The snapshot is
// current, never the caller's historical content reader.
type NodeReadAccess func(context.Context, model.PrincipalRef, driver.Reader, model.Ref) error

// NodeWriteAccess admits an address under the actual dispatched write method.
// The Writer still checks the complete proposal and its current authorization.
type NodeWriteAccess func(context.Context, model.PrincipalRef, driver.Reader, model.Ref, string) error

func WithNodeWriteReferenceAccess(access NodeWriteAccess) Option {
	return func(s *Service) { s.nodeWriteAccess = access }
}

type nodeWriteMethodKey struct{}

type nodeWriteMethod struct {
	name        string
	markPrivate func()
}

// WithNodeWriteMethod binds only the RPC's name lookup to its actual method.
// markPrivate tells the dispatcher that refusal details need read protection.
func WithNodeWriteMethod(ctx context.Context, method string, markPrivate func()) context.Context {
	return context.WithValue(ctx, nodeWriteMethodKey{}, nodeWriteMethod{method, markPrivate})
}

// RetiredWriteReference carries an owner solely for internal matching against
// the Writer's existing receipt. A principal lacking read access receives only
// the non-disclosing underlying error on a fresh write.
type RetiredWriteReference struct {
	Ref     model.Ref
	refusal error
}

func (e *RetiredWriteReference) Error() string { return e.refusal.Error() }
func (e *RetiredWriteReference) Unwrap() error { return e.refusal }

func WithNodeReferenceAccess(authority string, access NodeReadAccess) Option {
	return func(s *Service) {
		s.nodeReferencesConfigured = true
		s.nodeAuthority = authority
		s.nodeReadAccess = access
	}
}

type nodeReferenceEpoch struct {
	incarnation string
	head, floor model.Revision
	enabled     bool
}

// Stock binds the unmarked catalog for the duration of its exclusive lease.
// Other observations are shared only at the same incarnation, head and floor.
// Writer admission independently fences the marker on each commit.
func (s *Service) NodeReferencesEnabled(ctx context.Context) (bool, error) {
	if !s.nodeReferencesConfigured {
		return false, nil
	}
	return s.nodeIdentityEnabled(ctx)
}

func (s *Service) nodeIdentityEnabled(ctx context.Context) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := s.checkActiveLease(); err != nil {
		return false, err
	}
	if s.unmarkedNodeLease {
		return false, nil
	}
	meta, err := s.store.Meta(ctx)
	if err != nil {
		return false, mapped(err)
	}
	if cached := s.nodeReferenceEpoch.Load(); cached != nil && cached.incarnation == meta.Incarnation && cached.head == meta.Head && cached.floor == meta.HistoryFloor {
		return cached.enabled, nil
	}
	reader, err := s.store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
	if err != nil {
		return false, mapped(err)
	}
	defer reader.Close()
	epoch, err := s.identityVerifier.Epoch(ctx, reader)
	if err != nil {
		return false, err
	}
	s.nodeReferenceEpoch.Store(&nodeReferenceEpoch{incarnation: meta.Incarnation, head: meta.Head, floor: meta.HistoryFloor, enabled: epoch != nil})
	return epoch != nil, nil
}

func (s *Service) ResolveNodeReference(ctx context.Context, by model.PrincipalRef, ref model.NodeRef, asOf *AsOf) (model.Ref, error) {
	if err := ref.Validate(); err != nil {
		return model.Ref{}, failure("invalid_params", err.Error())
	}
	kind := driver.NameID
	if ref.Slug != nil {
		kind = driver.NameSlug
	}
	return s.resolveNode(ctx, by, ref.Value(), kind, asOf)
}

func (s *Service) ResolveScalarNodeReference(ctx context.Context, by model.PrincipalRef, name string, asOf *AsOf) (model.Ref, error) {
	if name == "" {
		return model.Ref{}, failure("invalid_params", "a node ID or slug is required")
	}
	// There is one permanent registry for both kinds. A scalar may use either
	// claim; the registry refuses collisions before either spelling is published.
	return s.resolveNode(ctx, by, name, driver.NameFree, asOf)
}

func (s *Service) resolveNode(ctx context.Context, by model.PrincipalRef, name string, want driver.NameKind, asOf *AsOf) (model.Ref, error) {
	current, err := s.reader(ctx, by, nil)
	if err != nil {
		return model.Ref{}, err
	}
	defer current.Close()
	epoch, err := s.identityVerifier.Epoch(ctx, current)
	if err != nil {
		return model.Ref{}, err
	}
	if epoch == nil {
		return model.Ref{}, failure(model.CodeUnsupported, "node references require a published projects-as-nodes migration")
	}
	content := current
	if asOf != nil {
		content, err = s.reader(ctx, by, asOf)
		if err != nil {
			return model.Ref{}, err
		}
		defer content.Close()
		if content.Snapshot().Incarnation != current.Snapshot().Incarnation {
			return model.Ref{}, failure("incarnation_changed", "node reference readers belong to different incarnations")
		}
	}
	return s.lookupNode(ctx, by, current, content, name, want, asOf != nil)
}

func (s *Service) lookupNode(ctx context.Context, by model.PrincipalRef, current, content driver.Reader, name string, want driver.NameKind, historical bool) (model.Ref, error) {
	names, ok := content.(driver.NameRegistryReader)
	if !ok {
		return model.Ref{}, failure(model.CodeUnsupported, "node registry is unavailable")
	}
	claim, err := names.NameReservation(ctx, name)
	if err != nil {
		return model.Ref{}, mapped(err)
	}
	missing := failure("not_found", "node was not found")
	write, _ := ctx.Value(nodeWriteMethodKey{}).(nodeWriteMethod)
	ref := model.RefByID(claim.ID, model.Natural64(0))
	if claim.Kind == driver.NameFree || want != driver.NameFree && claim.Kind != want {
		return model.Ref{}, missing
	}
	if write.name != "" && want == driver.NameFree && claim.Kind != driver.NameSlug {
		// The caller already supplied an exact ID. Its write owner checks
		// authorization and replay, including a just-completed workflow whose
		// active item has been removed from the checkpoint.
		return ref, nil
	}
	readErr := s.authorizeNodeReference(ctx, by, current, ref)
	if readErr != nil {
		var denied *model.Error
		if write.name == "" || s.nodeWriteAccess == nil || !errors.As(readErr, &denied) || denied.Data.Code != "not_found" {
			return model.Ref{}, readErr
		}
		write.markPrivate()
		err := s.nodeWriteAccess(ctx, by, current, ref, write.name)
		if errors.As(err, &denied) && (denied.Data.Code == "forbidden" || denied.Data.Code == "not_found") {
			return model.Ref{}, missing
		}
		if err != nil {
			return model.Ref{}, err
		}
		if !claim.Retired.IsZero() {
			return model.Ref{}, &RetiredWriteReference{Ref: ref, refusal: missing}
		}
	}
	if !claim.Retired.IsZero() {
		if historical {
			return model.Ref{}, missing
		}
		return model.Ref{}, s.retiredSlug(ctx, by, current, names, ref)
	}
	records, err := content.Get(ctx, []model.Ref{ref})
	if err != nil {
		return model.Ref{}, mapped(err)
	}
	if len(records) == 0 && !claim.Native && workflowRef(ref) {
		if err := s.resolveProviderNode(ctx, by, current, ref, historical); err != nil {
			return model.Ref{}, err
		}
		return ref, nil
	}
	if len(records) != 1 || records[0].Kind != "bead" || !sameResolvedRef(records[0].Ref, ref) {
		return model.Ref{}, missing
	}
	return ref, nil
}

// The caller has authorized disclosure of the immutable ID. Only the current
// snapshot can supply a replacement spelling for a retired slug.
func (s *Service) retiredSlug(ctx context.Context, by model.PrincipalRef, current driver.Reader, names driver.NameRegistryReader, ref model.Ref) error {
	uri := model.PlugURI{Authority: s.nodeAuthority, Ref: ref.ID}
	destination := uri.String()
	if destination == "" {
		owner, err := names.NameReservation(ctx, ref.ID)
		if err != nil {
			return mapped(err)
		}
		if owner.Kind != driver.NameID || owner.ID != ref.ID {
			return failure("internal_error", "retired slug has no matching ID reservation")
		}
		if !owner.Native && workflowRef(ref) {
			if err := s.resolveProviderNode(ctx, by, current, ref, false); err != nil {
				return err
			}
		}
		if owner.CurrentSlug != "" {
			active, err := names.NameReservation(ctx, owner.CurrentSlug)
			if err != nil {
				return mapped(err)
			}
			if active.Kind != driver.NameSlug || active.ID != ref.ID || !active.Retired.IsZero() {
				return failure("internal_error", "retired slug has no matching current slug reservation")
			}
			uri.Ref = owner.CurrentSlug
			destination = uri.String()
		}
	}
	data := model.ErrorData{Code: model.CodeSlugRetired, Hint: "slug is retired", Details: map[string]any{"id": ref.ID}}
	if destination != "" {
		data.Details["canonicalURI"] = destination
	} else {
		data.Hint = "slug is retired and the node has no current flat URI"
	}
	return &model.Error{Data: data}
}

func (s *Service) authorizeNodeReference(ctx context.Context, by model.PrincipalRef, current driver.Reader, ref model.Ref) error {
	if s.nodeReadAccess != nil {
		err := s.nodeReadAccess(ctx, by, current, ref)
		var denied *model.Error
		if errors.As(err, &denied) && (denied.Data.Code == "forbidden" || denied.Data.Code == "not_found") {
			return failure("not_found", "node was not found")
		}
		return err
	}
	if s.authorizationInstalled != nil && s.authorizationInstalled() {
		return failure("authz_unavailable", "current node read authorization is unavailable")
	}
	if by.Kind == "agent" || by.Sponsor != nil || len(by.Caveats) != 0 {
		return failure("authz_not_installed", "scoped principals require an authorization plugin")
	}
	return nil
}

// ScopeWorkflowProject authorizes the target and returns its internal
// workflow partition. The partition is never accepted from the public request.
func (s *Service) ScopeWorkflowProject(ctx context.Context, by model.PrincipalRef, scope model.ScopeSelector) (string, error) {
	current, err := s.reader(ctx, by, nil)
	if err != nil {
		return "", err
	}
	defer current.Close()
	return s.scopeWorkflowProjectAt(ctx, by, current, scope)
}

func (s *Service) scopeWorkflowProjectAt(ctx context.Context, by model.PrincipalRef, current driver.Reader, scope model.ScopeSelector) (string, error) {
	// When the graph scope policy is composed, use the same pinned target
	// resolver as the other typed APIs, including provider-owned scope nodes.
	if policy, ok := any(s).(interface {
		ResolveScopeOverlay(context.Context, model.PrincipalRef, driver.Reader, model.ScopeSelector) (string, error)
	}); ok {
		return policy.ResolveScopeOverlay(ctx, by, current, scope)
	}
	if err := scope.Validate(); err != nil {
		return "", failure("invalid_params", err.Error())
	}
	epoch, err := s.identityVerifier.Epoch(ctx, current)
	if err != nil {
		return "", mapped(err)
	}
	if epoch == nil {
		return "", failure(model.CodeUnsupported, "typed scopes require a published migration")
	}
	ref := model.RefByID(scope.ID, "0")
	if err := s.authorizeNodeReference(ctx, by, current, ref); err != nil {
		return "", err
	}
	rows, err := current.Get(ctx, []model.Ref{ref})
	if err != nil {
		return "", mapped(err)
	}
	absent := failure("not_found", "active scope was not found")
	if len(rows) != 1 || !sameResolvedRef(rows[0].Ref, ref) || rows[0].Kind != "bead" {
		return "", absent
	}
	node, err := scopeprojection.MigratedEndpoint(rows[0])
	if err != nil {
		return "", mapped(err)
	}
	if node.Archived {
		return "", absent
	}
	snapshot, err := certifiedIdentityCatalog(ctx, current, epoch)
	if err != nil {
		return "", err
	}
	// At the Slice 4 boundary resolve the two bindings from the pinned
	// graph. The member binding decides activity. The target binding routes
	// invocations for that scope to their workflow partition.
	members, targets, err := scopemigration.ReadOverlayBindings(ctx, s.store, current, snapshot)
	if err != nil {
		return "", mapped(err)
	}
	if !snapshot.Effective(members[scope.ID]).ActiveScope(scope.Type, node.Type, node.Status) {
		return "", absent
	}
	return targets[scope.ID], nil
}

// CheckPresenceScope authorizes the target and returns the readable subset
// of the requested branch-zero resources. Each closure partition is read
// once on the same snapshot, regardless of the number of resources.
func (s *Service) CheckPresenceScope(ctx context.Context, by model.PrincipalRef, scope model.ScopeSelector, refs []model.Ref) (map[string]bool, error) {
	current, err := s.reader(ctx, by, nil)
	if err != nil {
		return nil, err
	}
	defer current.Close()
	if _, err := s.scopeWorkflowProjectAt(ctx, by, current, scope); err != nil {
		return nil, err
	}
	if len(refs) == 0 {
		return nil, nil
	}
	epoch, err := s.identityVerifier.Epoch(ctx, current)
	if err != nil {
		return nil, mapped(err)
	}
	if epoch == nil {
		return nil, failure(model.CodeUnsupported, "typed scopes require a published migration")
	}
	snapshot, err := certifiedIdentityCatalog(ctx, current, epoch)
	if err != nil {
		return nil, err
	}
	sourceRows, err := current.Get(ctx, []model.Ref{model.RefByID(epoch.Pins.SourceOntologyID, "0")})
	if err != nil {
		return nil, mapped(err)
	}
	if len(sourceRows) != 1 {
		return nil, failure("authz_unavailable", "current ontology source is unavailable")
	}
	source := sourceRows[0]
	cert, err := scopecoverage.Read(ctx, current, source, snapshot)
	if err != nil {
		return nil, failure("authz_unavailable", "current scope membership is unavailable")
	}
	requested := make(map[string]model.Ref, len(refs))
	for _, ref := range refs {
		if !ref.IsID() || !ref.Branch.IsZero() || ref.ID == "" {
			return nil, failure("invalid_params", "presence membership requires an immutable branch-zero resource")
		}
		requested[ref.ID] = ref
	}
	allowed := make(map[string]bool, len(requested))
	if _, included := requested[scope.ID]; included {
		allowed[scope.ID] = true
	}
	remaining := scopeclosure.DefaultLimits().MaxRows
	for partition := range cert.ClosureDigests {
		image, err := scopecoverage.ReadClosure(ctx, current, source, snapshot, partition)
		if err != nil {
			return nil, failure("authz_unavailable", "current scope membership is unavailable")
		}
		remaining -= len(image.Rows)
		if remaining < 0 {
			return nil, failure("scope_too_large", "presence membership exceeds the closure row bound")
		}
		effective := snapshot.Effective(partition)
		for _, member := range image.Rows {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if member.Ancestor != scope.ID || requested[member.Member].ID == "" {
				continue
			}
			relation, ok := effective.ScopeRelation(member.Relation)
			if ok && !relation.Archived && relation.EdgeKind == member.Kind && slices.Contains(relation.TargetScopeTypes, scope.Type) {
				allowed[member.Member] = true
			}
		}
	}
	for id := range allowed {
		if id == scope.ID {
			continue
		}
		if err := s.authorizeNodeReference(ctx, by, current, requested[id]); err != nil {
			var refused *model.Error
			if errors.As(err, &refused) && refused.Data.Code == "not_found" {
				delete(allowed, id)
				continue
			}
			return nil, err
		}
	}
	return allowed, nil
}

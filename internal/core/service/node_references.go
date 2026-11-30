package service

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/scopeclosure"
	"github.com/buildbetter-app/plugs/internal/core/scopecoverage"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/core/scopeprojection"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	workflowplugin "github.com/buildbetter-app/plugs/plugins/workflow"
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
		s.nodeAuthority = authority
		s.nodeReadAccess = access
	}
}

// WithNodeReadRestrictions distinguishes the stock no-policy fallback from
// an installed read policy. Evaluate it again when releasing retained data.
func WithNodeReadRestrictions(installed func() bool) Option {
	return func(s *Service) { s.nodeReadRestrictions = installed }
}

// ReadPolicyInstalled reports whether an indivisible archive could contain
// records subject to a read policy. No existing point grant covers an archive.
func (s *Service) ReadPolicyInstalled() bool {
	if s.memoryReadAuthorizer != nil || s.authorizationInstalled != nil && s.authorizationInstalled() {
		return true
	}
	if s.nodeReadRestrictions != nil {
		return s.nodeReadRestrictions()
	}
	return s.nodeReadAccess != nil
}

type nodeReferenceEpoch struct {
	incarnation string
	head, floor model.Revision
	enabled     bool
}

// NodeReferenceLedger identifies the store and fencing lease covered by a
// domain policy. Archive managers may share that policy only for this ledger.
type NodeReferenceLedger interface {
	OwnsNodeReferenceLedger(driver.Store, driver.ActiveLease) bool
}

func (s *Service) OwnsNodeReferenceLedger(store driver.Store, lease driver.ActiveLease) bool {
	return s != nil && s.store != nil && reflect.ValueOf(s.store).Comparable() && s.store == store &&
		s.lease != nil && lease != nil && s.lease.Lost() != nil && s.lease.Lost() == lease.Lost()
}

// NodeReferenceAccessConfigured reports whether the host supplied a policy for
// marked RPCs, including an explicit choice of the stock fallback.
func (s *Service) NodeReferenceAccessConfigured() bool {
	return s != nil && s.nodeReadAccess != nil
}

// Stock binds the unmarked catalog for the duration of its exclusive lease.
// Other observations are shared only at the same incarnation, head and floor.
// Writer admission independently fences the marker on each commit.
func (s *Service) NodeReferencesEnabled(ctx context.Context) (bool, error) {
	// A storage-free service can supply legacy descriptors but has no ledger
	// from which to serve history. A real store must authenticate its marker.
	if s != nil && s.store == nil && s.nodeReadAccess == nil {
		return false, nil
	}
	if s == nil || s.store == nil || s.lease == nil {
		return false, failure("internal_error", "service requires a store and active lease")
	}
	marked, err := s.nodeIdentityEnabled(ctx)
	if err == nil && marked && s.nodeReadAccess == nil {
		return false, failure("authz_unavailable", "marked RPCs require node reference access")
	}
	return marked, err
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
	// A migration is a committed changeset. An empty ledger cannot contain
	// a marker or a retained history of its removal.
	if s.nodeReadAccess == nil && meta.Head.IsZero() && meta.HistoryFloor.IsZero() {
		return false, nil
	}
	if cached := s.nodeReferenceEpoch.Load(); cached != nil && cached.incarnation == meta.Incarnation && cached.head == meta.Head && cached.floor == meta.HistoryFloor {
		return cached.enabled, nil
	}
	marked, err := s.nodeMarkerAt(ctx, meta)
	if err != nil {
		return false, err
	}
	s.nodeReferenceEpoch.Store(&nodeReferenceEpoch{incarnation: meta.Incarnation, head: meta.Head, floor: meta.HistoryFloor, enabled: marked})
	return marked, nil
}

// nodeMarkerAt authenticates the migration marker on one pinned snapshot and
// releases that snapshot. Releasing it is part of the observation: a close that
// reports a failure (lease loss, cancellation, a failed rollback) means the
// snapshot did not end cleanly, so the answer is not trusted, reported or cached.
// A failure of the observation itself is returned unchanged; the close error does
// not replace it.
func (s *Service) nodeMarkerAt(ctx context.Context, meta driver.Meta) (marked bool, err error) {
	reader, err := s.store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
	if err != nil {
		return false, mapped(err)
	}
	// The deferred close also runs if the verifier panics.
	defer func() {
		if closeErr := reader.Close(); closeErr != nil && err == nil {
			marked, err = false, mapped(closeErr)
		}
	}()
	epoch, err := s.identityVerifier.Epoch(ctx, reader)
	return epoch != nil, err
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

// Hydrated report members have already passed the graph or provider's
// existence checks. Marked RPCs must also check each ID under current policy.
func (s *Service) nodeReportAccess(ctx context.Context, by model.PrincipalRef, current driver.Reader) func(context.Context, model.Ref) (bool, error) {
	if _, marked := ctx.Value(nodeReferenceCallerKey{}).(*nodeReferenceCaller); !marked {
		return nil
	}
	return func(ctx context.Context, ref model.Ref) (bool, error) {
		err := s.authorizeNodeReference(ctx, by, current, ref)
		var denied *model.Error
		if errors.As(err, &denied) && denied.Data.Code == "not_found" {
			return false, nil
		}
		return err == nil, err
	}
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

// ResolveScopeOverlay verifies both scope activity and current access before a
// caller can use the workflow this node supplies to its members.
func (s *Service) ResolveScopeOverlay(ctx context.Context, by model.PrincipalRef, r driver.Reader, target model.ScopeSelector) (string, error) {
	if err := target.Validate(); err != nil {
		return "", failure("invalid_params", err.Error())
	}
	if err := s.authorizeNodeReference(ctx, by, r, model.RefByID(target.ID, "0")); err != nil {
		return "", err
	}
	view, err := scopemigration.PolicyAt(ctx, s.store, r)
	if err != nil {
		return "", mapped(err)
	}
	if view == nil {
		return "", failure(model.CodeUnsupported, "the typed scope contract requires a published migration")
	}
	node, err := view.Target(ctx, target)
	if errors.Is(err, scopeclosure.ErrInvalid) || errors.Is(err, driver.ErrNotFound) {
		return "", failure("not_found", "scope was not found")
	}
	if err != nil {
		return "", mapped(err)
	}
	return node.Overlay, nil
}

func (s *Service) CheckScopeAccess(ctx context.Context, by model.PrincipalRef, target model.ScopeSelector) error {
	r, err := s.reader(ctx, by, nil)
	if err != nil {
		return err
	}
	defer r.Close()
	_, err = s.ResolveScopeOverlay(ctx, by, r, target)
	return err
}

// requirePointWriteSelector admits the selector shape for an ordinary point
// write. The Writer authorizes the immutable target with this scope in its
// proposal, including for principals that cannot read the target or scope.
func (s *Service) requirePointWriteSelector(ctx context.Context, meta model.WriteMeta) error {
	if strings.TrimSpace(meta.Project) != "" {
		return nil
	}
	if meta.Scope != nil {
		if err := meta.Scope.Validate(); err != nil {
			return failure("invalid_params", err.Error())
		}
		marked, err := s.nodeIdentityEnabled(ctx)
		if err != nil {
			return err
		}
		if marked {
			return nil
		}
	}
	return failure("project_required", "supply a project")
}

// ScopeWorkflowProject authorizes the target and returns its internal
// workflow partition. The partition is never accepted from the public request.
func (s *Service) ScopeWorkflowProject(ctx context.Context, by model.PrincipalRef, scope model.ScopeSelector) (string, error) {
	current, err := s.reader(ctx, by, nil)
	if err != nil {
		return "", err
	}
	defer current.Close()
	return s.ResolveScopeOverlay(ctx, by, current, scope)
}

func (s *Service) scopeReader(ctx context.Context, by model.PrincipalRef) (driver.CheckpointInventory, driver.CoreSnapshotExpectation, error) {
	var head driver.CoreSnapshotExpectation
	if err := s.admit(ctx, by); err != nil {
		return nil, head, err
	}
	store, ok := s.store.(driver.CheckpointInventoryStore)
	if !ok {
		return nil, head, failure("authz_unavailable", "current scope snapshot is unavailable")
	}
	meta, err := s.store.Meta(ctx)
	if err != nil {
		return nil, head, mapped(err)
	}
	current, err := store.ReadCheckpointInventory(ctx, driver.View{Incarnation: meta.Incarnation})
	if err != nil {
		return nil, head, mapped(err)
	}
	if err := s.admit(ctx, by); err != nil {
		_ = current.Close()
		return nil, head, err
	}
	head = driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: meta.Incarnation, Head: *current.Snapshot().At}
	return current, head, nil
}

func (s *Service) resolveScope(ctx context.Context, by model.PrincipalRef, current driver.CheckpointInventory, head driver.CoreSnapshotExpectation, scope model.ScopeSelector, requested map[string]model.Ref, allowed map[string]bool) (string, uint64, error) {
	if err := scope.Validate(); err != nil {
		return "", 0, failure("invalid_params", err.Error())
	}
	epoch, err := s.identityVerifier.Epoch(ctx, current)
	if err != nil {
		return "", 0, mapped(err)
	}
	if epoch == nil {
		return "", 0, failure(model.CodeUnsupported, "typed scopes require a published migration")
	}
	ref := model.RefByID(scope.ID, "0")
	if err := s.authorizeNodeReference(ctx, by, current, ref); err != nil {
		return "", 0, err
	}
	rows, err := current.Get(ctx, []model.Ref{ref})
	if err != nil {
		return "", 0, mapped(err)
	}
	absent := failure("not_found", "active scope was not found")
	if len(rows) != 1 || !sameResolvedRef(rows[0].Ref, ref) || rows[0].Kind != "bead" {
		return "", 0, absent
	}
	node, err := scopeprojection.MigratedEndpoint(rows[0])
	if err != nil {
		return "", 0, mapped(err)
	}
	if node.Archived {
		return "", 0, absent
	}
	// Authenticate the installed declarations independently of the old
	// materialized closure. The rebuild below validates today's joint graph.
	snapshot, err := identityCatalog(ctx, current, epoch, func(ctx context.Context, r scopecoverage.Reader, source driver.Record, snapshot ontology.Snapshot) error {
		return scopecoverage.VerifyFieldDefinitions(ctx, r, head.StoreID, source, snapshot)
	})
	if err != nil {
		return "", 0, err
	}
	admission, err := s.ScopeSourceAdmission(ctx)
	if err != nil {
		return "", 0, mapped(err)
	}
	provider, err := workflowplugin.ScanScopeCheckpoint(ctx, current, head, admission)
	if err != nil {
		return "", 0, mapped(err)
	}
	var visit func(scopeclosure.Image)
	if len(requested) != 0 {
		visit = func(image scopeclosure.Image) {
			effective := snapshot.Effective(image.Binding.Overlay)
			for _, member := range image.Rows {
				if member.Ancestor != scope.ID || requested[member.Member].ID == "" {
					continue
				}
				relation, ok := effective.ScopeRelation(member.Relation)
				if ok && !relation.Archived && relation.EdgeKind == member.Kind && slices.Contains(relation.TargetScopeTypes, scope.Type) {
					allowed[member.Member] = true
				}
			}
		}
	}
	bindings, err := scopemigration.ReadPinnedOverlayImages(ctx, s.store, current, snapshot, provider, visit)
	if err != nil {
		if errors.Is(err, scopeclosure.ErrBudget) {
			return "", 0, failure("scope_too_large", "current scope exceeds the closure bound")
		}
		if ctx.Err() != nil {
			return "", 0, ctx.Err()
		}
		return "", 0, failure("authz_unavailable", "current scope membership is unavailable")
	}
	// The target can itself be a member of a different overlay. Its member
	// binding governs activity while its independent target binding routes writes.
	if !snapshot.Effective(bindings.Members[scope.ID]).ActiveScope(scope.Type, node.Type, node.Status) {
		return "", 0, absent
	}
	return bindings.Targets[scope.ID], provider.Namespace.Expected, nil
}

// CheckPresenceScope admits the target and returns readable graph members plus
// a publication check. The check reauthorizes the target and admitted members
// and rejects changed graph or provider state without rebuilding the closure.
func (s *Service) CheckPresenceScope(ctx context.Context, by model.PrincipalRef, scope model.ScopeSelector, refs []model.Ref) (map[string]bool, func(context.Context) error, error) {
	requested := make(map[string]model.Ref, len(refs))
	for _, ref := range refs {
		if !ref.IsID() || !ref.Branch.IsZero() || ref.ID == "" {
			return nil, nil, failure("invalid_params", "presence membership requires an immutable branch-zero resource")
		}
		requested[ref.ID] = ref
	}
	current, head, err := s.scopeReader(ctx, by)
	if err != nil {
		return nil, nil, err
	}
	defer current.Close()
	allowed := make(map[string]bool, len(requested))
	_, generation, err := s.resolveScope(ctx, by, current, head, scope, requested, allowed)
	if err != nil {
		return nil, nil, err
	}
	if requested[scope.ID].ID != "" {
		allowed[scope.ID] = true
	}
	members := make([]model.Ref, 0, len(allowed))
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
			return nil, nil, err
		}
		members = append(members, requested[id])
	}
	return allowed, func(ctx context.Context) error {
		return s.checkPresenceSnapshot(ctx, by, scope, members, head, generation)
	}, nil
}

func (s *Service) checkPresenceSnapshot(ctx context.Context, by model.PrincipalRef, scope model.ScopeSelector, members []model.Ref, head driver.CoreSnapshotExpectation, generation uint64) error {
	current, err := s.reader(ctx, by, nil)
	if err != nil {
		return err
	}
	defer current.Close()
	view := current.Snapshot()
	changed := failure("busy", "scope membership changed during presence read")
	if view.At == nil || *view.At != head.Head || view.Incarnation != head.Incarnation {
		return changed
	}
	if err := s.authorizeNodeReference(ctx, by, current, model.RefByID(scope.ID, "0")); err != nil {
		return err
	}
	for _, ref := range members {
		if err := s.authorizeNodeReference(ctx, by, current, ref); err != nil {
			var refused *model.Error
			if errors.As(err, &refused) && refused.Data.Code == "not_found" {
				return failure("busy", "member authorization changed during presence read")
			}
			return err
		}
	}
	store, ok := s.store.(driver.CheckpointStore)
	if !ok {
		return failure("authz_unavailable", "current scope checkpoint is unavailable")
	}
	checkpoint, err := store.LoadCheckpoint(ctx, driver.SourcePlaneWorkflowNamespaceV1)
	if err != nil {
		return mapped(err)
	}
	meta, err := s.store.Meta(ctx)
	if err != nil {
		return mapped(err)
	}
	if checkpoint.Generation != generation || meta.Head != head.Head || meta.Incarnation != head.Incarnation || meta.StoreID != head.StoreID {
		return changed
	}
	return s.admit(ctx, by)
}

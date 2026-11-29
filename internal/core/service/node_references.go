package service

import (
	"context"
	"errors"

	"github.com/buildbetter-app/plugs/internal/core/model"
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

// Discovery and request admission share this observation only while the
// incarnation, head and retention floor match. Writer admission independently
// fences the marker on each commit.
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
	if claim.Kind == driver.NameFree {
		// Ephemeral items created after migration live only in the workflow
		// checkpoint. Its exact item ID grammar cannot be a slug or a minted
		// ordinary ID. An absent registry entry alone never proves existence.
		ref = model.RefByID(name, model.Natural64(0))
		if want == driver.NameSlug || !workflowRef(ref) || validateWorkflowRef(ref) != nil {
			return model.Ref{}, missing
		}
		if historical {
			// A name reserved only later has no identity in this content
			// snapshot. Do not replace a historical miss with a current owner.
			currentNames, ok := current.(driver.NameRegistryReader)
			if !ok {
				return model.Ref{}, failure(model.CodeUnsupported, "node registry is unavailable")
			}
			lifetime, err := currentNames.NameReservation(ctx, name)
			if err != nil {
				return model.Ref{}, mapped(err)
			}
			if lifetime.Kind != driver.NameFree {
				return model.Ref{}, missing
			}
		}
	} else if want != driver.NameFree && claim.Kind != want {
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
		uri := model.PlugURI{Authority: s.nodeAuthority, Ref: ref.ID}
		if err := uri.Validate(); err != nil {
			// Imported provider IDs can contain '/'. The flat URI grammar
			// forbids that separator even when it is percent-encoded.
			if workflowRef(ref) {
				if err := s.resolveProviderNode(ctx, by, current, ref, false); err != nil {
					return model.Ref{}, err
				}
			}
			return model.Ref{}, failure(model.CodeUnsupported, "this node ID cannot be represented in a flat node URI")
		}
		return model.Ref{}, &model.Error{Data: model.ErrorData{Code: "slug_retired", Hint: "slug is retired", Details: map[string]any{"id": ref.ID, "canonicalURI": uri.String()}}}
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
	if claim.Kind == driver.NameFree || len(records) != 1 || records[0].Kind != "bead" || !sameResolvedRef(records[0].Ref, ref) {
		return model.Ref{}, missing
	}
	return ref, nil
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

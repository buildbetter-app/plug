package authzrpc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/scopeclosure"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	workflowplugin "github.com/buildbetter-app/plugs/plugins/workflow"
)

// The trusted Writer identifies active changes only after the installed source
// provider has admitted them. Their immutable project binding is still resolved
// through the SAME tracked authority registry. Original bead method policies,
// including enclosing tx.apply and each close, remain in the installed chain.
type sourceWriteSlice struct {
	authz.Slice
	projects map[string]authz.ProjectBinding
}

func (s *sourceWriteSlice) SourceBeadReference(ref model.Ref) bool {
	_, found := s.projects[ref.ID]
	return found && authz.CanonicalRef(ref) == nil
}

func (s *sourceWriteSlice) ProjectForBead(ctx context.Context, ref model.Ref) (authz.ProjectBinding, error) {
	if project, ok := s.projects[ref.ID]; ok {
		return project, ctx.Err()
	}
	return s.Slice.ProjectForBead(ctx, ref)
}

func (s *slice) providerPartition(ctx context.Context, ref model.Ref) (string, bool, error) {
	if s.scopes == nil || authz.CanonicalRef(ref) != nil || !workflowItemRef(ref) {
		return "", false, nil
	}
	partition, found, err := s.scopes.policy.ProviderPartition(ctx, ref.ID)
	if errors.Is(err, scopeclosure.ErrInvalid) {
		return "", false, nil
	}
	return partition, found, err
}

func providerImageMatches(raw json.RawMessage, id, partition string) bool {
	if !json.Valid(raw) {
		return false
	}
	seenID, seenPartition := false, false
	err := model.VisitJSONObject(raw, func(key string, value []byte) error {
		switch {
		case strings.EqualFold(key, "id"):
			var v string
			if key != "id" || seenID || json.Unmarshal(value, &v) != nil || v != id {
				return forbidden("source workflow identity changed")
			}
			seenID = true
		case strings.EqualFold(key, "project"):
			var v string
			if key != "project" || seenPartition || json.Unmarshal(value, &v) != nil || v != partition {
				return forbidden("source workflow partition changed")
			}
			seenPartition = true
		}
		return nil
	})
	return err == nil && seenID && seenPartition
}

func checkProviderImages(change port.Change, method, partition string) error {
	if !providerImageMatches(change.Before, change.Resource.Ref.ID, partition) {
		return forbidden("source workflow pre-image changed")
	}
	after := bytes.TrimSpace(change.After)
	if len(after) == 0 || bytes.Equal(after, []byte("null")) {
		if change.Op.Kind != model.OpClose && method != "bead.close" {
			return forbidden("source workflow post-image required")
		}
	} else if !providerImageMatches(after, change.Resource.Ref.ID, partition) {
		return forbidden("source workflow post-image changed")
	}
	return nil
}

func sourceAuthorizationSlice(ctx context.Context, base *slice, stage port.AuthorizationStage, proposal port.ProposedChange, nativeClaim bool) (authz.Slice, error) {
	projects := map[string]authz.ProjectBinding{}
	for _, change := range proposal.Changes {
		if change.Resource.Kind != "workflow_item" {
			continue
		}
		if !workflowItemRef(change.Resource.Ref) || authz.CanonicalRef(change.Resource.Ref) != nil {
			return nil, forbidden("unsupported writer resource")
		}
		physical := service.SourceClaimPartition(ctx, change.Resource.Ref, proposal.Meta.Project)
		if base.scopes != nil {
			partition, found, err := base.providerPartition(ctx, change.Resource.Ref)
			if err != nil {
				return nil, hierarchyUnavailable()
			}
			// Imported claims carry an exact physical route. The native scoped
			// claim adapter instead supplies the actual provider changes from
			// its detached, checkpoint-fenced snapshot. In that path Project is
			// the queue route, not the partition; check the images below.
			if !found || physical != "" && physical != partition && !(nativeClaim && base.selected != nil) {
				return nil, forbidden("source workflow partition is unavailable")
			}
			_, member, err := base.targetBinding(ctx, authz.Resource{Kind: authz.Bead, Ref: change.Resource.Ref})
			if err != nil {
				return nil, hierarchyUnavailable()
			}
			if !member {
				return nil, forbidden("source workflow membership is unavailable")
			}
			if stage != port.AuthorizeReplay {
				if err := checkProviderImages(change, proposal.Meta.Method, partition); err != nil {
					return nil, err
				}
			}
			continue
		}
		project, ok := base.projectByName(proposal.Meta.Project)
		if !ok {
			return nil, forbidden("source workflow project is not authorized")
		}
		if stage != port.AuthorizeReplay {
			for _, raw := range []json.RawMessage{change.Before, change.After} {
				if len(raw) == 0 || string(raw) == "null" {
					continue
				} // a completed run has no live after body
				var image struct {
					ID      string `json:"id"`
					Project string `json:"project"`
				}
				if json.Unmarshal(raw, &image) != nil || image.ID != change.Resource.Ref.ID || image.Project != physical {
					return nil, forbidden("source workflow project assignment changed")
				}
			}
		}
		projects[change.Resource.Ref.ID] = authz.ProjectBinding{Name: proposal.Meta.Project, Ref: project, Found: true}
	}
	if len(projects) == 0 {
		return base, nil
	}
	return &sourceWriteSlice{Slice: base, projects: projects}, nil
}

func (s *GuardedService) sourceRuntimeInstalled() bool {
	installed, ok := s.delegate.(interface{ SourceRuntimeInstalled() bool })
	return ok && installed.SourceRuntimeInstalled()
}

// InstallSourceWorkflow installs the host-verified joint binding on the same
// domain object already captured by the authenticated RPC handler.
func (s *GuardedService) InstallSourceWorkflow(ctx context.Context, provider *workflowplugin.Provider, profile driver.RestoreImportProfile, commit driver.SourcePlaneCommitBindingV1, receipt driver.IdempotencyRecord) error {
	host, ok := s.delegate.(interface {
		InstallSourceWorkflow(context.Context, *workflowplugin.Provider, driver.RestoreImportProfile, driver.SourcePlaneCommitBindingV1, driver.IdempotencyRecord) error
	})
	if !ok {
		return driver.ErrUnsupported
	}
	return host.InstallSourceWorkflow(ctx, provider, profile, commit, receipt)
}

func (s *GuardedService) sourceRead(ctx context.Context, caller authz.Caller, authority *slice, ref model.Ref, project, method string) (bool, error) {
	return s.sourceReadInScope(ctx, caller, authority, ref, project, project, method)
}

// workflowMemberRead verifies the provider route and checks disclosure in the
// report's selected scope. Native items retain the report's project permit.
func (s *GuardedService) workflowMemberRead(ctx context.Context, caller authz.Caller, authority *slice, ref model.Ref, partition, selectedProject, method string) (bool, error) {
	if s.sourceRuntimeInstalled() {
		return s.sourceReadInScope(ctx, caller, authority, ref, partition, selectedProject, method)
	}
	if authority.scopes != nil && authority.selected != nil {
		if partition == "" {
			return false, nil
		}
		if member, err := authority.providerMember(ctx, ref, partition); err != nil || !member {
			return false, err
		}
	}
	return s.checker.workflowRead(ctx, caller, authority, method, selectedProject)
}

func (s *GuardedService) sourceReadInScope(ctx context.Context, caller authz.Caller, authority *slice, ref model.Ref, partition, scopeProject, method string) (bool, error) {
	return s.sourceAccessInScope(ctx, caller, authority, ref, partition, scopeProject, authz.Read, method)
}

// A provider item can retain its imported partition after membership moves.
// Verify that physical route and evaluate the per-item grant in the selected scope.
func (s *GuardedService) sourceAccessInScope(ctx context.Context, caller authz.Caller, authority *slice, ref model.Ref, partition, scopeProject string, action authz.Action, method string) (bool, error) {
	host, ok := s.delegate.(interface {
		SourceWorkflowProject(model.Ref) (string, bool)
	})
	if !ok {
		return false, nil
	}
	bound, found := host.SourceWorkflowProject(ref)
	if !found || partition == "" || bound != partition {
		return false, nil
	}
	return s.checker.sourceAccessBound(ctx, caller, authority, ref, partition, scopeProject, action, method)
}

// sourceReadAddress authorizes a source-facing alias against its immutable
// imported project before asking the provider to resolve an active target.
// This keeps a retired or absent source target on the same non-disclosing
// boundary as an unreadable target.
func (s *GuardedService) sourceReadAddress(ctx context.Context, caller authz.Caller, authority *slice, ref model.Ref, project, method string) (bool, error) {
	// Mapping source-facing aliases to current targets requires the read API's
	// pinned routing view. Until then only a canonical provider ID is admitted.
	if authority.scopes != nil {
		return false, nil
	}
	host, ok := s.delegate.(interface {
		SourceAddressProject(string, model.Ref) (string, bool)
	})
	if !ok {
		return false, nil
	}
	bound, found := host.SourceAddressProject(project, ref)
	if !found || bound != project {
		return false, nil
	}
	return s.checker.sourceAccessBound(ctx, caller, authority, ref, bound, bound, authz.Read, method)
}

// Reports supply the expected physical partition. A scoped point call already
// verified its exact provider route in the core and supplies no expectation.
func (s *slice) providerMember(ctx context.Context, ref model.Ref, partition string) (bool, error) {
	physical, found, err := s.providerPartition(ctx, ref)
	if err != nil {
		return false, hierarchyUnavailable()
	}
	if !found || physical == "" || partition != "" && physical != partition {
		return false, nil
	}
	_, member, err := s.targetBinding(ctx, authz.Resource{Kind: authz.Bead, Ref: ref})
	return member, err
}

func (c *Checker) sourceAccessBound(ctx context.Context, caller authz.Caller, authority *slice, ref model.Ref, partition, project string, action authz.Action, method string) (bool, error) {
	var facts authz.Slice = authority
	if authority.scopes == nil {
		registry, found := authority.projectByName(project)
		if !found {
			return false, nil
		}
		facts = &sourceWriteSlice{Slice: authority, projects: map[string]authz.ProjectBinding{ref.ID: {Name: project, Ref: registry, Found: true}}}
	} else if member, err := authority.providerMember(ctx, ref, partition); err != nil || !member {
		return false, err
	}
	decisions, err := c.chain.Check(ctx, facts, []authz.CheckRequest{{Caller: caller, Action: action, Resource: authz.Resource{Kind: authz.Bead, Ref: ref}, Method: method}})
	if err != nil {
		return false, authzError(err)
	}
	if len(decisions) != 1 {
		return false, &model.Error{Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
	}
	return decisions[0].Effect == authz.Allow, nil
}

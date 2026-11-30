package authzrpc

import (
	"context"
	"encoding/json"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/port"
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

func sourceAuthorizationSlice(ctx context.Context, base *slice, stage port.AuthorizationStage, proposal port.ProposedChange) (authz.Slice, error) {
	projects := map[string]authz.ProjectBinding{}
	for _, change := range proposal.Changes {
		if change.Resource.Kind != "workflow_item" {
			continue
		}
		if change.Resource.Kind != "workflow_item" || !workflowItemRef(change.Resource.Ref) || authz.CanonicalRef(change.Resource.Ref) != nil {
			return nil, forbidden("unsupported writer resource")
		}
		project, ok := base.projectByName(proposal.Meta.Project)
		if !ok {
			return nil, forbidden("source workflow project is not authorized")
		}
		if stage != port.AuthorizeReplay {
			physical := service.SourceClaimPartition(ctx, change.Resource.Ref, proposal.Meta.Project)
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

// workflowMemberRead verifies an imported item's physical partition and checks
// disclosure in the report's selected project for imported and native items.
func (s *GuardedService) workflowMemberRead(ctx context.Context, caller authz.Caller, authority *slice, ref model.Ref, partition, selectedProject, method string) (bool, error) {
	if s.sourceRuntimeInstalled() {
		return s.sourceReadInScope(ctx, caller, authority, ref, partition, selectedProject, method)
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
	if !found || bound != partition {
		return false, nil
	}
	return s.checker.sourceAccessBound(ctx, caller, authority, ref, scopeProject, action, method)
}

// sourceReadAddress authorizes a source-facing alias against its immutable
// imported project before asking the provider to resolve an active target.
// This keeps a retired or absent source target on the same non-disclosing
// boundary as an unreadable target.
func (s *GuardedService) sourceReadAddress(ctx context.Context, caller authz.Caller, authority *slice, ref model.Ref, project, method string) (bool, error) {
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
	return s.checker.sourceAccessBound(ctx, caller, authority, ref, bound, authz.Read, method)
}

func (c *Checker) sourceAccessBound(ctx context.Context, caller authz.Caller, authority *slice, ref model.Ref, bound string, action authz.Action, method string) (bool, error) {
	registry, found := authority.projectByName(bound)
	if !found {
		return false, nil
	}
	facts := &sourceWriteSlice{Slice: authority, projects: map[string]authz.ProjectBinding{ref.ID: {Name: bound, Ref: registry, Found: true}}}
	decisions, err := c.chain.Check(ctx, facts, []authz.CheckRequest{{Caller: caller, Action: action, Resource: authz.Resource{Kind: authz.Bead, Ref: ref}, Method: method}})
	if err != nil {
		return false, authzError(err)
	}
	if len(decisions) != 1 {
		return false, &model.Error{Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
	}
	return decisions[0].Effect == authz.Allow, nil
}

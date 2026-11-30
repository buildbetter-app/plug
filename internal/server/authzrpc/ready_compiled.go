package authzrpc

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// readyProjectFilter binds a finite compiled policy to the current project
// facts before the core Ready traversal starts. The returned template remains
// request-bound; each traversal page reloads facts from its own reader and
// retains the existing final authority fence.
func (s *GuardedService) readyProjectFilter(ctx context.Context, by model.PrincipalRef, snapshot Snapshot, project, method string, action authz.Action) (authz.Caller, *slice, authz.FilterTemplate, error) {
	caller, err := s.checker.callerFor(ctx, by)
	if err != nil {
		return authz.Caller{}, nil, authz.FilterTemplate{}, authzError(err)
	}
	authority, err := s.checker.load(ctx, snapshot, caller)
	if err != nil {
		return caller, nil, authz.FilterTemplate{}, &model.Error{Message: "authorization facts unavailable", Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
	}
	if _, found := authority.workflowProjectRef(project); !found {
		return caller, authority, authz.FilterTemplate{}, driver.ErrUnsupported
	}
	template, err := s.checker.chain.Compile(authz.ListRequest{Caller: caller, Action: action, ResourceKind: authz.Bead, Method: method})
	if err != nil {
		return caller, authority, authz.FilterTemplate{}, err
	}
	return caller, authority, template, nil
}

// compiledReady is the main-stage guarded finite-policy entry point. The core
// service owns the complete Ready domain traversal and applies this trusted
// predicate before slicing; the fallback below remains available for
// check-only policies and storage adapters without that capability.
func (s *GuardedService) compiledReady(ctx context.Context, by model.PrincipalRef, req service.ReadyRequest) (service.BeadPage, error) {
	readyFilter, compiled, err := s.compiledReadyFilter(ctx, by, req.Project)
	if err != nil {
		return service.BeadPage{}, err
	}
	if !compiled {
		return service.BeadPage{}, driver.ErrUnsupported
	}
	return s.collectReady(ctx, by, req, readyFilter, true)
}

// readyMembershipImage is the semantic source image used by the v2 cursor
// commitment. Parent disclosure and links are intentionally excluded: they
// are projections after membership selection, while source revision, fields,
// workflow plane and identity are the membership inputs.
type readyMembershipImage struct {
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
}

func readyMembershipImageOf(item service.Bead) readyMembershipImage {
	return readyMembershipImage{ID: item.ID, Type: item.Type, Project: item.Project, Status: item.Status,
		Revision: item.Revision, Fields: item.Fields, Plane: item.Plane, Kind: item.Kind,
		Plugin: item.Plugin, WorkflowRunID: item.WorkflowRunID}
}

func writeReadyFrame(h interface{ Write([]byte) (int, error) }, value []byte) {
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(value)))
	_, _ = h.Write(size[:])
	_, _ = h.Write(value)
}

func writeReadyCount(h interface{ Write([]byte) (int, error) }, count uint64) {
	var encoded [8]byte
	binary.BigEndian.PutUint64(encoded[:], count)
	_, _ = h.Write(encoded[:])
}

// readyMembershipV2 commits the complete authorized sequence, including the
// compiled rank, identity and workflow tail. The v2 domain marker
// is separate from the legacy length-prefixed digest; old signed cursors keep
// using the latter until their normal expiry.
func readyMembershipV2(items []service.Bead) (string, error) {
	core := sha256.New()
	workflow := make([][]byte, 0)
	var coreCount uint64
	for _, item := range items {
		image, err := json.Marshal(readyMembershipImageOf(item))
		if err != nil {
			return "", err
		}
		if item.Kind == "workflow.item" {
			workflow = append(workflow, image)
			continue
		}
		// Legacy pages signed the integer rank in this position. A declared
		// ordering is bound by the sequence and its complete field images.
		leaf, err := json.Marshal(struct {
			ID    string          `json:"id"`
			Rank  *int            `json:"priority,omitempty"`
			Image json.RawMessage `json:"image"`
		}{ID: item.ID, Rank: item.LegacyReadyRank, Image: image})
		if err != nil {
			return "", err
		}
		writeReadyFrame(core, leaf)
		coreCount++
	}
	coreCommit := sha256.New()
	_, _ = coreCommit.Write([]byte("plug.ready.radix.v2\x00"))
	writeReadyCount(coreCommit, coreCount)
	_, _ = coreCommit.Write([]byte(hex.EncodeToString(core.Sum(nil))))

	membership := sha256.New()
	_, _ = membership.Write([]byte("plug.ready.membership.v2\x00"))
	writeReadyCount(membership, coreCount)
	_, _ = membership.Write([]byte(hex.EncodeToString(coreCommit.Sum(nil))))
	writeReadyCount(membership, uint64(len(workflow)))
	for _, image := range workflow {
		writeReadyFrame(membership, image)
	}
	return "v2:" + hex.EncodeToString(membership.Sum(nil)), nil
}

// indexedScopedReady applies the fixed, project-wide read policy before the
// SQL page or aggregate. Finite reference caveats become SQL predicates.
// Other policies use the per-resource guard. No authorization decision survives a call.
func (s *GuardedService) indexedScopedReady(ctx context.Context, by model.PrincipalRef, req service.ReadyRequest, grouped bool) (service.BeadPage, map[string]int, error) {
	indexed, ok := s.delegate.(interface {
		SelectIndexedScopeReady(context.Context, model.PrincipalRef, service.ReadyRequest, bool, service.ScopeReadyAuthority) (service.BeadPage, map[string]int, error)
	})
	if s.checker == nil {
		return service.BeadPage{}, nil, hierarchyUnavailable()
	}
	chain := s.checker.chain
	if !ok || len(chain.Rules) != 1 || len(chain.Links) != 0 || by.Sponsor != nil {
		return service.BeadPage{}, nil, driver.ErrUnsupported
	}
	if _, ok := chain.Rules[0].(*authzfixed.RuleSet); !ok {
		return service.BeadPage{}, nil, driver.ErrUnsupported
	}
	var refs []string
	if len(by.Caveats) != 0 {
		// The finite refs caveat is the only supported per-resource
		// restriction here. Intersect it in SQL before ordering or grouping.
		if len(by.Caveats) != 1 || by.Caveats["refs"] == nil {
			return service.BeadPage{}, nil, driver.ErrUnsupported
		}
		raw, err := json.Marshal(by.Caveats["refs"])
		var allowed []model.Ref
		if err != nil || json.Unmarshal(raw, &allowed) != nil || allowed == nil {
			return service.BeadPage{}, nil, driver.ErrUnsupported
		}
		refs = make([]string, 0, len(allowed))
		for _, ref := range allowed {
			if authz.CanonicalRef(ref) != nil {
				return service.BeadPage{}, nil, driver.ErrUnsupported
			}
			refs = append(refs, ref.ID)
		}
	}
	caller, err := s.checker.callerFor(ctx, by)
	if err != nil {
		return service.BeadPage{}, nil, authzError(err)
	}
	template, err := chain.Compile(authz.ListRequest{Caller: caller, Action: authz.Read, ResourceKind: authz.Bead, Method: "bead.ready"})
	if err != nil {
		return service.BeadPage{}, nil, authzError(err)
	}
	var binding string
	var revision model.Revision
	page, groups, err := indexed.SelectIndexedScopeReady(ctx, by, req, grouped, func(ctx context.Context, r driver.Reader) (bool, []string, error) {
		authority, err := s.checker.load(ctx, r, caller)
		if err != nil {
			return false, nil, hierarchyUnavailable()
		}
		revision = authority.authorizationRevision
		if pos := req.Position; pos != nil && (!pos.AuthorizationBound || pos.AuthorizationRevision != revision) {
			return false, nil, &model.Error{Data: model.ErrorData{Code: "cursor_invalid", Hint: "authorization facts changed since cursor issuance"}}
		}
		facts, err := readySnapshotFacts(ctx, authority)
		if err != nil {
			return false, nil, err
		}
		permit := true
		var allowedRefs []string
		if refs != nil {
			candidates := make([]model.Ref, len(refs))
			for i, id := range refs {
				candidates[i] = model.RefByID(id, model.Natural64(0))
			}
			rows, err := r.Get(ctx, candidates)
			if err != nil {
				return false, nil, err
			}
			present := make(map[string]bool, len(rows))
			for _, row := range rows {
				if row.Kind == "bead" && authz.CanonicalRef(row.Ref) == nil {
					present[row.Ref.ID] = true
				}
			}
			allowedRefs = make([]string, 0, len(refs))
			for _, id := range refs {
				if !present[id] {
					continue
				}
				candidatePermit, err := template.Match(ctx, facts, authz.Resource{Kind: authz.Bead, Ref: model.RefByID(id, model.Natural64(0))})
				if err != nil {
					return false, nil, authzError(err)
				}
				if candidatePermit {
					allowedRefs = append(allowedRefs, id)
				}
			}
		} else {
			// The scope certificate proves every returned candidate is a member.
			// Check the selected immutable target itself, rather than inventing a
			// synthetic resource that scope admission can never authorize.
			wasDirectTarget := authority.directTarget
			authority.directTarget = true
			permit, err = template.Match(ctx, facts, authz.Resource{Kind: authz.Bead, Ref: model.RefByID(req.Scope.ID, model.Natural64(0))})
			authority.directTarget = wasDirectTarget
			if err != nil {
				return false, nil, authzError(err)
			}
		}
		binding, err = s.checker.readAuthorityBinding(ctx, caller, authority, r)
		return permit, allowedRefs, err
	})
	if err != nil {
		return service.BeadPage{}, nil, err
	}
	if err := s.checker.ValidateReadAuthorityBinding(ctx, by, binding); err != nil {
		return service.BeadPage{}, nil, err
	}
	if page.Next != nil {
		page.Next.AuthorizationRevision = revision
		page.Next.AuthorizationBound = true
	}
	return page, groups, nil
}

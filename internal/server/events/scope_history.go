package events

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"

	core "github.com/buildbetter-app/plugs/internal/core/events"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// ScopeAccess checks the current node policy and returns the declared relations
// applicable to the selected scope. Inactive nodes must still be authorizable
// for a replay of the change that made them inactive.
type ScopeAccess func(context.Context, model.PrincipalRef, driver.Reader, core.ScopeSelector) (ScopeDependencies, error)

type ScopeDependencies struct {
	Relations  []string
	Commitment core.ScopeCommitment
	// NestedNodeTypes contains graph node types admitted to nested membership.
	NestedNodeTypes []string
}

// ScopeMembershipAt reads certified membership for a source ID on the supplied
// snapshot. The host can supply direct or nested membership as declared by its
// ontology. The callback owns coverage validation and returns errors on gaps.
type ScopeMembershipAt func(context.Context, driver.Reader, core.ScopeSelector, string) (bool, error)

type ScopeHistory struct {
	store       ReadStore
	publication *scopemigration.PublicationVerifier
	access      ScopeAccess
	member      ScopeMembershipAt
}

func NewScopeHistory(store ReadStore, access ScopeAccess, member ScopeMembershipAt) *ScopeHistory {
	return &ScopeHistory{store: store, publication: scopemigration.NewPublicationVerifier(store), access: access, member: member}
}

func (h *ScopeHistory) Resolve(ctx context.Context, by model.PrincipalRef, scope core.ScopeSelector, head core.Head) (core.ScopeRead, error) {
	if h == nil || h.store == nil || h.access == nil || h.member == nil {
		return core.ScopeRead{}, core.ErrResourceAuthorization
	}
	reader, err := h.read(ctx, head.Incarnation, head.Revision)
	if err != nil {
		return core.ScopeRead{}, err
	}
	defer reader.Close()
	epoch, err := h.publication.Open(ctx, reader)
	if err != nil {
		return core.ScopeRead{}, boundaryError(ctx, h.store, head.Incarnation, err)
	}
	if epoch == nil {
		return core.ScopeRead{}, &model.Error{Data: model.ErrorData{Code: "invalid_params", Hint: "typed scope history requires a migrated ledger"}}
	}
	dependencies, err := h.access(ctx, by, reader, scope)
	if err != nil {
		return core.ScopeRead{}, err
	}
	relations := slices.Clone(dependencies.Relations)
	nestedTypes := slices.Clone(dependencies.NestedNodeTypes)
	matchEvent := func(ctx context.Context, event model.DurableEvent) (core.ScopeMatch, error) {
		id, bead := strings.CutPrefix(event.Resource, "bead/")
		if !bead {
			return core.ScopeMatch{}, nil
		}
		revision, err := event.Revision.Uint64()
		if err != nil || revision == 0 || event.Incarnation != head.Incarnation {
			return core.ScopeMatch{}, fmt.Errorf("invalid scope event position")
		}
		var match core.ScopeMatch
		scopeNode := false
		for _, side := range []struct {
			image map[string]any
			at    uint64
		}{{event.Before, revision - 1}, {event.After, revision}} {
			if side.image == nil {
				continue
			}
			if side.at < epoch.Revision() {
				project, _ := side.image["project"].(string)
				target, found := epoch.SourceScope(project)
				match.Member = match.Member || found && target.ID == scope.ID
				continue
			}
			if core.IsScopeEdgeEvent(event) {
				relation, _ := side.image["relation"].(string)
				if !slices.Contains(relations, relation) {
					continue
				}
				target, _ := side.image["target"].(map[string]any)
				targetID, _ := target["id"].(string)
				targetType, _ := target["type"].(string)
				covered := targetID == scope.ID
				if !covered && slices.Contains(nestedTypes, targetType) {
					covered, err = h.contains(ctx, head.Incarnation, side.at, scope, targetID)
					if err != nil {
						return core.ScopeMatch{}, err
					}
				}
				match.Member = match.Member || covered
				match.Reset = match.Reset || covered
				continue
			}
			if id == scope.ID {
				match.Member = true
				scopeNode = true
			} else {
				typ, _ := side.image["type"].(string)
				scopeNode = scopeNode || slices.Contains(nestedTypes, typ)
				if !match.Member {
					match.Member, err = h.contains(ctx, head.Incarnation, side.at, scope, id)
					if err != nil {
						return core.ScopeMatch{}, err
					}
				}
			}
		}
		if match.Member && scopeNode && !reflect.DeepEqual(event.Before, event.After) {
			match.Reset = true
		}
		return match, nil
	}
	return core.ScopeRead{Match: matchEvent, Commitment: dependencies.Commitment}, nil
}

func (h *ScopeHistory) read(ctx context.Context, incarnation string, revision model.Revision) (driver.Reader, error) {
	reader, err := h.store.Read(ctx, driver.View{Incarnation: incarnation, At: &revision})
	if err != nil {
		return nil, boundaryError(ctx, h.store, incarnation, err)
	}
	snapshot := reader.Snapshot()
	if snapshot.At == nil || snapshot.At.String() != revision.String() || snapshot.Incarnation != incarnation || !snapshot.Branch.IsZero() {
		_ = reader.Close()
		return nil, fmt.Errorf("invalid pinned scope history snapshot")
	}
	return reader, nil
}

func (h *ScopeHistory) contains(ctx context.Context, incarnation string, at uint64, scope core.ScopeSelector, id string) (bool, error) {
	reader, err := h.read(ctx, incarnation, model.Natural64(at))
	if err != nil {
		return false, err
	}
	defer reader.Close()
	return h.member(ctx, reader, scope, id)
}

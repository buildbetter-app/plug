package workflow

import (
	"context"
	"sort"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/pluginapi"
)

// BlockedGraph is one read-only checkpoint observation. Hidden workflow item
// bodies never leave the provider. Their incoming ordinary relations remain
// internal unknown facts so a blocked read can count, rather than disclose,
// an unreadable reason. This method performs no expiry cleanup or publication.
type BlockedGraph struct {
	Items     []ItemView
	Hidden    []BlockedGraphNode
	Relations []RelationView
	Revision  pluginapi.Revision
}

// ScopedBlockedGraph collects evaluation facts for the selected subjects in
// one pinned checkpoint. Bodies are returned only for selected, owned items.
// The callback supplies ordinary outgoing links and, for waits-for, children
// from the pinned core reader.
func (p *PinnedScopeReady) ScopedBlockedGraph(ctx context.Context, by model.PrincipalRef, meta model.WriteMeta, members map[string]bool, maxDepth, maxWork int, ordinary func(string, bool) ([]RelationView, []string, error)) (BlockedGraph, error) {
	if _, _, err := principalScope(by, effectiveAgent(by, meta)); err != nil {
		return BlockedGraph{}, fail("invalid_params", "invalid principal")
	}
	if len(members) == 0 {
		return BlockedGraph{Revision: p.revision}, nil
	}
	tooLarge := func() error { return fail("scope_too_large", "typed blocked graph exceeds its read budget") }
	work := maxWork
	spend := func(n int) bool { work -= n; return work >= 0 }
	// Mixed edges from ordinary sources reside on the target item. Parent
	// pointers also live on the child. Index these checkpoint facts once.
	inbound := map[string][]relationState{}
	children := map[string][]string{}
	for _, item := range p.state.Items {
		if err := ctx.Err(); err != nil {
			return BlockedGraph{}, err
		}
		if !spend(1 + len(item.Inbound) + len(item.Links)) {
			return BlockedGraph{}, tooLarge()
		}
		if item.Parent != nil {
			children[item.Parent.ID] = append(children[item.Parent.ID], item.ID)
		}
		for _, link := range item.Inbound {
			inbound[link.From] = append(inbound[link.From], link)
			if link.Kind == "parent-child" {
				children[link.To.ID] = append(children[link.To.ID], link.From)
			}
		}
		for _, link := range item.Links {
			if link.Kind == "parent-child" {
				children[link.To.ID] = append(children[link.To.ID], item.ID)
			}
		}
	}
	type step struct {
		id       string
		children bool
	}
	seen := map[step]bool{}
	var queue []step
	enqueue := func(dst *[]step, id string, children bool) {
		v := step{id, children}
		if !seen[v] {
			seen[v] = true
			*dst = append(*dst, v)
		}
	}
	for id := range members {
		enqueue(&queue, id, false)
	}
	result := BlockedGraph{Revision: p.revision}
	emitted := map[string]bool{}
	meta.Project = ""
	for depth := 0; len(queue) > 0; depth++ {
		if depth >= maxDepth || !spend(len(queue)) {
			return BlockedGraph{}, tooLarge()
		}
		var next []step
		for _, visit := range queue {
			if err := ctx.Err(); err != nil {
				return BlockedGraph{}, err
			}
			item, provider := p.state.Items[visit.id]
			var outgoing []RelationView
			if provider {
				if !emitted[item.ID] {
					emitted[item.ID] = true
					if members[item.ID] && p.provider.authorized(item, by, meta) == nil {
						view := itemViewAt(item, p.provider.now())
						view.CreatedAt = p.state.Runs[item.RunID].CreatedAt.UTC()
						result.Items = append(result.Items, view)
					} else {
						result.Hidden = append(result.Hidden, BlockedGraphNode{ID: item.ID, Project: item.Project, Status: item.Status, Parent: cloneRef(item.Parent)})
					}
				}
				if item.Parent != nil {
					enqueue(&next, item.Parent.ID, false)
				}
				for _, link := range item.Links {
					outgoing = append(outgoing, relationView(link))
				}
			}
			for _, link := range inbound[visit.id] {
				outgoing = append(outgoing, relationView(link))
			}
			result.Relations = append(result.Relations, outgoing...)
			// A workflow parent and its inbound parent-child relations live
			// in this checkpoint. Only ordinary spawners have core child indexes.
			if !provider {
				links, descendants, err := ordinary(visit.id, visit.children)
				if err != nil {
					return BlockedGraph{}, err
				}
				if !spend(len(links) + len(descendants)) {
					return BlockedGraph{}, tooLarge()
				}
				outgoing = append(outgoing, links...)
				for _, child := range descendants {
					enqueue(&next, child, false)
				}
			}
			if visit.children {
				for _, child := range children[visit.id] {
					enqueue(&next, child, false)
				}
			}
			for _, link := range outgoing {
				if relationBlocks(link.Kind, link.Metadata) || link.Kind == "parent-child" {
					enqueue(&next, link.To.ID, link.Kind == "waits-for")
				}
			}
		}
		queue = next
	}
	result.Relations = dedupeRelationViews(result.Relations)
	return result, nil
}

// BlockedGraphNode is an internal evaluation fact. The host never projects a
// hidden node, but must retain its topology and terminal state for child gates.
type BlockedGraphNode struct {
	ID, Project, Status string
	Parent              *model.Ref
}

func (p *Provider) BlockedGraph(ctx context.Context, by model.PrincipalRef, meta model.WriteMeta) (BlockedGraph, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, _, err := principalScope(by, effectiveAgent(by, meta)); err != nil {
		return BlockedGraph{}, fail("invalid_params", "invalid principal")
	}
	value, revision, err := p.readState(ctx)
	if err != nil {
		return BlockedGraph{}, err
	}
	result := BlockedGraph{Revision: revision, Items: []ItemView{}, Relations: []RelationView{}}
	ids := make([]string, 0, len(value.Items))
	for id := range value.Items {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return BlockedGraph{}, err
		}
		item := value.Items[id]
		visible := p.authorized(item, by, meta) == nil
		if visible {
			result.Items = append(result.Items, p.itemViewIn(value, item))
		} else {
			result.Hidden = append(result.Hidden, BlockedGraphNode{ID: item.ID, Project: item.Project, Status: item.Status, Parent: cloneRef(item.Parent)})
		}
		for _, link := range item.Links {
			result.Relations = append(result.Relations, relationView(link))
		}
		// An inbound edge's subject is an ordinary bead. Its own read policy
		// is evaluated by the host on the same pinned core reader.
		for _, link := range item.Inbound {
			result.Relations = append(result.Relations, relationView(link))
		}
	}
	result.Relations = dedupeRelationViews(result.Relations)
	return result, nil
}

package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	workflowplugin "github.com/buildbetter-app/plugs/plugins/workflow"
)

type BlockedBead struct {
	Bead           Bead
	BlockedBy      []model.Ref
	BlockedByCount int
	HiddenBlockers int
}

type BlockedPage struct {
	Items            []BlockedBead
	AsOf             AsOf
	Next             *PagePosition
	WorkflowSnapshot *WorkflowPageSnapshot
	Membership       string
	ScopeCommitment  string `json:"-"`
}

// Blocked derives a listing from the current graph. Explicit stored blocked
// flags remain write guards; they are neither trusted nor repaired here.
func (s *Service) Blocked(ctx context.Context, by model.PrincipalRef, req ReadyRequest) (BlockedPage, error) {
	read, closeRead := s.nodeRelationAccess(ctx, by)
	defer closeRead()
	if read == nil {
		return s.BlockedWithFilter(ctx, by, req, nil)
	}
	return s.BlockedWithFilter(ctx, by, req, func(ctx context.Context, r driver.Reader, bead Bead) (bool, error) {
		ref := model.RefByID(bead.ID, "0")
		if req.Scope != nil && bead.Kind == "workflow.item" {
			// ScopedBlockedGraph has already checked membership and owner visibility.
			return s.readScopedWorkflowPoint(ctx, by, r, req.Project, bead.Project, ref, false, nil)
		}
		return read(bead.Project, ref)
	})
}

// BlockedWithFilter applies current subject and reason visibility before the
// page boundary. A hidden or unresolved reason contributes only to counts.
func (s *Service) BlockedWithFilter(ctx context.Context, by model.PrincipalRef, req ReadyRequest, allowed ReadyAuthorizer) (BlockedPage, error) {
	limit, err := pageOptions(pageProject(ctx, req.Project), req.ViewID, req.Cursor, req.Filter, req.Limit)
	if model.ScopeFromContext(ctx) == nil && err == nil {
		err = s.validateLegacyFilter(req.Project, req.Filter)
	}
	if err != nil {
		return BlockedPage{}, err
	}
	if err := validatePosition(req.Position); err != nil {
		return BlockedPage{}, err
	}
	r, err := s.reader(ctx, by, nil)
	if err != nil {
		return BlockedPage{}, err
	}
	defer r.Close()
	var graph map[string]storedBead
	scopeCommitment := ""
	var scopeMembers map[string]bool
	if req.Scope != nil {
		if err := s.AuthorizeScopeAt(ctx, by, r, *req.Scope.Model()); err != nil {
			return BlockedPage{}, err
		}
		selected, selectErr := s.selectScope(ctx, r, req.Project, req.Scope, req.ScopeBudget, false)
		if selectErr != nil {
			return BlockedPage{}, selectErr
		}
		graph = selected.Rows
		if s.workflowProvider() == nil {
			graph, err = s.expandScopeDependencies(ctx, r, graph, req.ScopeBudget, false)
		}
		scopeMembers = selected.MemberIDs
		scopeCommitment = selected.Commitment
	} else {
		graph, err = s.ontology.scanBeads(ctx, r, s.identityVerifier)
	}
	if err != nil {
		return BlockedPage{}, err
	}
	workflow := map[string]Bead{}
	hiddenWorkflow := map[string]bool{}
	var binding *WorkflowPageSnapshot
	var scopedNamespace driver.CheckpointExpectation
	if provider := s.workflowProvider(); provider != nil {
		meta := workflowMeta(by, "bead.blocked", req.Project, req.Agent)
		var observed workflowplugin.BlockedGraph
		if scopeMembers == nil {
			observed, err = provider.BlockedGraph(ctx, by, meta)
		} else {
			observed, scopedNamespace, err = s.scopedBlockedGraph(ctx, by, req, r, graph, scopeMembers)
		}
		if err != nil {
			return BlockedPage{}, err
		}
		binding = &WorkflowPageSnapshot{Revision: model.Revision(observed.Revision)}
		for _, node := range observed.Hidden {
			hiddenWorkflow[node.ID] = true
			workflow[node.ID] = Bead{ID: node.ID, Project: node.Project, Status: node.Status, Kind: "workflow.item"}
			graph[node.ID] = storedBead{doc: pipeline.Document{ID: node.ID, Type: "issue", Project: node.Project, Parent: node.Parent, Fields: map[string]any{"status": node.Status}}}
		}
		for _, item := range observed.Items {
			bead := workflowBead(item)
			workflow[item.ID] = bead
			fields := cloneMap(bead.Fields)
			if fields == nil {
				fields = map[string]any{}
			}
			fields["status"], fields["title"] = item.Status, item.Title
			graph[item.ID] = storedBead{doc: pipeline.Document{ID: item.ID, Type: item.Type, Project: item.Project, Parent: item.Parent, Fields: fields}}
		}
		for _, relation := range observed.Relations {
			row, exists := graph[relation.From]
			if !exists {
				continue
			}
			if relation.Kind == "parent-child" {
				if scopeMembers != nil {
					// Every ordinary row, including inverse-index children, has
					// its resolved HierarchyParent from decodeDocument.
					if !s.validScopedParentFact(relation.To) || row.doc.Parent != nil && !sameResolvedRef(*row.doc.Parent, relation.To) {
						return BlockedPage{}, failure("unsupported", "invalid or conflicting scoped parent facts")
					}
				} else if row.doc.Parent != nil && row.doc.Parent.ID != relation.To.ID {
					return BlockedPage{}, failure("internal_error", "conflicting mixed graph parents")
				}
				ref := relation.To
				row.doc.Parent = &ref
			} else {
				row.doc.Links = append(row.doc.Links, pipeline.Link{To: relation.To, Kind: relation.Kind, Properties: relation.Properties.Clone(), Metadata: relation.Metadata})
			}
			graph[relation.From] = row
		}
	}
	items, err := s.blockedItems(ctx, by, r, req, allowed, graph, scopeMembers, workflow, hiddenWorkflow)
	if err != nil {
		return BlockedPage{}, err
	}
	view := r.Snapshot()
	current, err := s.store.Meta(ctx)
	if err != nil {
		return BlockedPage{}, mapped(err)
	}
	if current.Incarnation != view.Incarnation || current.Head != *view.At {
		return BlockedPage{}, failure("cursor_invalid", "blocked graph changed during collection; restart paging")
	}
	if provider := s.workflowProvider(); provider != nil {
		if scopeMembers != nil {
			image, err := provider.PinScopeReady(ctx)
			if err != nil {
				return BlockedPage{}, mapped(err)
			}
			if image.Head.Check(current) != nil || image.Namespace != scopedNamespace {
				return BlockedPage{}, failure("cursor_invalid", "workflow blocked graph changed during collection; restart paging")
			}
		} else {
			check, err := provider.BlockedGraph(ctx, by, workflowMeta(by, "bead.blocked", req.Project, req.Agent))
			if err != nil {
				return BlockedPage{}, err
			}
			if binding.Revision != model.Revision(check.Revision) {
				return BlockedPage{}, failure("cursor_invalid", "workflow blocked graph changed during collection; restart paging")
			}
		}
	}
	data, err := json.Marshal(items)
	if err != nil {
		return BlockedPage{}, err
	}
	sum := sha256.Sum256(data)
	membership := hex.EncodeToString(sum[:])
	asOf := AsOf{Revision: *view.At, Incarnation: view.Incarnation}
	offset := 0
	if req.Position != nil {
		position := req.Position
		if position.AsOf != asOf || position.Offset > len(items) || position.ReadyMembership != membership || position.ScopeCommitment != scopeCommitment || !sameBlockedWorkflow(position.WorkflowSnapshot, binding) {
			return BlockedPage{}, failure("cursor_invalid", "blocked cursor does not match the graph and visibility snapshot")
		}
		offset = position.Offset
	}
	end := min(offset+limit, len(items))
	page := BlockedPage{Items: items[offset:end], AsOf: asOf, WorkflowSnapshot: binding, Membership: membership, ScopeCommitment: scopeCommitment}
	if end < len(items) {
		page.Next = &PagePosition{Offset: end, AsOf: asOf, WorkflowSnapshot: binding, ReadyMembership: membership, ScopeCommitment: scopeCommitment}
	}
	if err := s.admit(ctx, by); err != nil {
		return BlockedPage{}, err
	}
	return page, nil
}

// Dependencies outside the address can determine blocked status. Only certified
// members may be disclosed as subjects, blockers, or embedded graph links.
func (s *Service) blockedItems(ctx context.Context, by model.PrincipalRef, r driver.Reader, req ReadyRequest, allowed ReadyAuthorizer, graph map[string]storedBead, scopeMembers map[string]bool, workflow map[string]Bead, hiddenWorkflow map[string]bool) ([]BlockedBead, error) {
	reasons, err := s.blockedReasons(ctx, graph, workflow)
	if err != nil {
		return nil, err
	}
	opaqueSourceParent := false
	if req.Filter != nil && req.Filter.Parent != "" {
		ref := model.RefByID(req.Filter.Parent, model.Natural64(0))
		if scopeMembers != nil {
			if !validReadyParentRef(ref) {
				if !s.acceptsSourceParentFilter(ref) {
					return nil, failure("invalid_params", "filter.parent requires a branch-zero bead or workflow item ID")
				}
				opaqueSourceParent = true
			}
		} else if err := driver.ValidateHierarchyRef(ref); err != nil {
			return nil, failure("invalid_params", "filter.parent requires a branch-zero bead ID")
		}
	}
	visible := map[string]bool{}
	beads := map[string]Bead{}
	var subjects []string
	if scopeMembers == nil {
		subjects = sortedIDs(graph)
	} else {
		subjects = make([]string, 0, len(scopeMembers))
		for id := range scopeMembers {
			if _, exists := graph[id]; exists {
				subjects = append(subjects, id)
			}
		}
		sort.Strings(subjects)
	}
	for _, id := range subjects {
		bead, isWorkflow := workflow[id]
		if !isWorkflow {
			bead, err = beadValue(graph[id])
			if err != nil {
				return nil, err
			}
		}
		if scopeMembers != nil && isWorkflow {
			bead.Parent = refID(graph[id].doc.Parent)
		}
		beads[id] = bead
		if hiddenWorkflow[id] {
			visible[id] = false
			continue
		}
		visible[id] = true
		if allowed != nil {
			visible[id], err = allowed(ctx, r, bead)
			if err != nil {
				return nil, err
			}
		}
	}
	// For opaque imported selectors, hidden and unbound IDs yield the same
	// empty page. Existing ordinary and native parent filters retain their
	// descendant selection semantics.
	if opaqueSourceParent && !visible[req.Filter.Parent] {
		return []BlockedBead{}, nil
	}
	items := []BlockedBead{}
	visibleRun := workflowRunProjection(ctx, s.nodeReportAccess(ctx, by, r))
	for _, id := range subjects {
		row := graph[id]
		_, isWorkflow := workflow[id]
		if !visible[id] || len(reasons[id]) == 0 || !matchesFilterSurface(row, req.Project, req.Scope, req.Filter, false) || req.Filter != nil && req.Filter.Parent != "" && (row.doc.Parent == nil || row.doc.Parent.ID != req.Filter.Parent) || isWorkflow && req.Filter != nil && req.Filter.IncludeEphemeral != nil && !*req.Filter.IncludeEphemeral {
			continue
		}
		bead := beads[id]
		bead.Blocked = true
		// Relations are a projection too: a hidden reason must not escape
		// through the embedded bead's parent or links.
		bead.Links = nil
		for _, link := range row.doc.Links {
			if link.TargetKind != model.LinkTargetExternal && link.To.IsID() && link.To.Branch.IsZero() && visible[link.To.ID] {
				for _, relation := range beads[id].Links {
					if relation.To == link.To && relation.Kind == link.Kind {
						bead.Links = append(bead.Links, relation)
						break
					}
				}
			}
		}
		if bead.Parent != "" && !visible[bead.Parent] {
			bead.Parent, bead.ParentHidden = "", true
		}
		bead.WorkflowRunID, err = visibleRun(bead.WorkflowRunID)
		if err != nil {
			return nil, err
		}
		item := BlockedBead{Bead: bead, BlockedBy: []model.Ref{}, BlockedByCount: len(reasons[id])}
		for _, reason := range reasons[id] {
			if !reason.Unresolved && visible[reason.Ref.ID] {
				item.BlockedBy = append(item.BlockedBy, reason.Ref)
			} else {
				item.HiddenBlockers++
			}
		}
		items = append(items, item)
	}
	return items, nil
}

// Traverse the two pinned graph planes from certified members. Ordinary
// blockers and spawner children are hydrated on demand on the core reader.
func (s *Service) scopedBlockedGraph(ctx context.Context, by model.PrincipalRef, req ReadyRequest, r driver.Reader, graph map[string]storedBead, members map[string]bool) (workflowplugin.BlockedGraph, driver.CheckpointExpectation, error) {
	var out workflowplugin.BlockedGraph
	var namespace driver.CheckpointExpectation
	budget, err := req.ScopeBudget.normalized()
	if err != nil {
		return out, namespace, err
	}
	image, err := s.workflowProvider().PinScopeReady(ctx)
	if err != nil {
		return out, namespace, mapped(err)
	}
	covered, err := s.scopeCoversWorkflow(ctx, r, req.Project, image.Head, image.Namespace)
	if err != nil {
		return out, namespace, err
	}
	if !covered {
		return out, namespace, failure("cursor_invalid", "workflow blocked graph does not match the core snapshot")
	}
	decoder := s.beadReadDecoder(ctx, r, false)
	ordinary := func(id string, children bool) ([]workflowplugin.RelationView, []string, error) {
		ref := model.RefByID(id, "0")
		row, found := graph[id]
		if !found {
			records, err := r.Get(ctx, []model.Ref{ref})
			if err != nil {
				return nil, nil, mapped(err)
			}
			if len(records) > 0 {
				if len(records) != 1 || records[0].Kind != "bead" || !sameResolvedRef(records[0].Ref, ref) {
					return nil, nil, failure("internal_error", "scope dependency returned an invalid bead")
				}
				doc, err := decoder(records[0])
				if err != nil {
					return nil, nil, err
				}
				row = storedBead{record: records[0], doc: doc}
				graph[id] = row
			}
		}
		// decodeDocument resolves the ordinary parent from both retained
		// representations. Emit it once, even when both were persisted.
		var links []workflowplugin.RelationView
		for _, link := range row.doc.Links {
			if link.Kind != "parent-child" && link.TargetKind != model.LinkTargetExternal && link.To.IsID() && link.To.Branch.IsZero() {
				links = append(links, workflowplugin.RelationView{From: id, To: link.To, Kind: link.Kind})
			}
		}
		if row.doc.Parent != nil {
			links = append(links, workflowplugin.RelationView{From: id, To: *row.doc.Parent, Kind: "parent-child"})
		}
		if !children {
			return links, nil, nil
		}
		spawned := map[string]storedBead{}
		if err := s.addScopeWaitChildren(ctx, r, spawned, ref, budget, false); err != nil {
			return nil, nil, err
		}
		for child, fact := range spawned {
			graph[child] = fact
		}
		return links, sortedIDs(spawned), nil
	}
	out, err = image.ScopedBlockedGraph(ctx, by, workflowMeta(by, "bead.blocked", "", req.Agent), members, budget.MaxDepth, budget.MaxWork, ordinary)
	return out, image.Namespace, err
}

func sameBlockedWorkflow(a, b *WorkflowPageSnapshot) bool {
	return a == nil && b == nil || a != nil && b != nil && a.Equal(b)
}

// blockedReasons never follows its own public API or the stored projection.
// Direct reasons win over parent fallback. A queue propagates blocked parents
// once through their children, so deep chains never consume the call stack.
type blockedReason struct {
	Ref        model.Ref
	Unresolved bool
}

func (s *Service) blockedReasons(ctx context.Context, graph map[string]storedBead, workflow map[string]Bead) (map[string][]blockedReason, error) {
	terminal := func(row storedBead) bool {
		if _, ok := workflow[row.doc.ID]; ok {
			return state(row.doc).Status == "closed"
		}
		return s.ontology.effective(row.doc.Project).SatisfiesBlocks(state(row.doc).Status)
	}
	children := map[string][]string{}
	allChildren := map[string][]storedBead{}
	for id, row := range graph {
		if row.doc.Parent != nil {
			allChildren[row.doc.Parent.ID] = append(allChildren[row.doc.Parent.ID], row)
			if state(row.doc).Status != "pinned" && !terminal(row) {
				children[row.doc.Parent.ID] = append(children[row.doc.Parent.ID], id)
			}
		}
	}
	blocked := map[string]bool{}
	direct := map[string][]blockedReason{}
	queue := []string{}
	for _, id := range sortedIDs(graph) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		row := graph[id]
		if state(row.doc).Status == "pinned" || terminal(row) {
			continue
		}
		unique := map[string]blockedReason{}
		for _, link := range row.doc.Links {
			if link.Kind != "blocks" && link.Kind != "conditional-blocks" && link.Kind != "waits-for" && !(link.Kind == "parent-child" && link.TargetKind == model.LinkTargetExternal) {
				continue
			}
			blocker, exists := graph[link.To.ID]
			unresolved := !exists || link.TargetKind == model.LinkTargetExternal || !link.To.IsID() || !link.To.Branch.IsZero()
			satisfied, display := false, true
			if !unresolved {
				satisfied = terminal(blocker)
				display = !satisfied
				if link.Kind == "conditional-blocks" {
					_, ephemeral := workflow[blocker.doc.ID]
					satisfied = !ephemeral && s.ontology.effective(blocker.doc.Project).SatisfiesConditionalBlocks(state(blocker.doc).Status)
					// The adopted failure-only condition differs from native's closed
					// target rule: an unmet terminal outcome remains an explicit reason.
					display = !satisfied
				}
				if link.Kind == "waits-for" {
					// Native membership and displayed reasons are separate. A satisfied
					// gate to an open spawner still appears beside another blocker; a
					// closed spawner is omitted even when its live children block the gate.
					if link.Metadata != nil && link.Metadata.AlsoBlocks && !terminal(blocker) {
						satisfied = false
					} else {
						openChild, terminalChild := false, false
						for _, child := range allChildren[blocker.doc.ID] {
							if terminal(child) {
								terminalChild = true
							} else {
								openChild = true
							}
						}
						satisfied = !openChild || link.Metadata != nil && link.Metadata.Gate == "any-children" && terminalChild
					}
				}
			}
			if !satisfied {
				blocked[id] = true
			}
			if display {
				key, _ := json.Marshal(link.To)
				previous := unique[string(key)]
				unique[string(key)] = blockedReason{Ref: link.To, Unresolved: unresolved || previous.Unresolved}
			}
		}
		if row.doc.Parent != nil {
			if _, exists := graph[row.doc.Parent.ID]; !exists {
				blocked[id] = true
				if len(unique) == 0 {
					key, _ := json.Marshal(row.doc.Parent)
					unique[string(key)] = blockedReason{Ref: *row.doc.Parent, Unresolved: true}
				}
			}
		}
		for _, reason := range unique {
			direct[id] = append(direct[id], reason)
		}
		sort.Slice(direct[id], func(i, j int) bool {
			a, b := direct[id][i].Ref, direct[id][j].Ref
			if a.ID != b.ID {
				return a.ID < b.ID
			}
			if a.Key != b.Key {
				return a.Key < b.Key
			}
			return a.Branch < b.Branch
		})
		if blocked[id] {
			queue = append(queue, id)
		}
	}
	for index := 0; index < len(queue); index++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		for _, id := range children[queue[index]] {
			if !blocked[id] {
				blocked[id] = true
				queue = append(queue, id)
			}
		}
	}
	reasons := map[string][]blockedReason{}
	for id := range blocked {
		if len(direct[id]) > 0 {
			reasons[id] = direct[id]
		} else if parent := graph[id].doc.Parent; parent != nil {
			_, exists := graph[parent.ID]
			reasons[id] = []blockedReason{{Ref: *parent, Unresolved: !exists}}
		}
	}
	return reasons, nil
}

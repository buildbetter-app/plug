package pipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"sort"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
)

// effectiveOntology returns the pinned Effective ontology for project without
// importing service, cached per project on prepared to avoid repeated lookups
// on large batches.
func (w *Writer) effectiveOntology(p *prepared, project string) ontology.Effective {
	if p != nil && p.effectiveCache != nil {
		if eff, ok := p.effectiveCache[project]; ok {
			return eff
		}
	}
	var source any = w.cfg.ontology
	if p != nil && p.claimOntology != nil {
		source = p.claimOntology
	}
	edges, ok := source.(EdgeOntology)
	if !ok || edges == nil {
		return ontology.Effective{}
	}
	eff := edges.EdgeOntology(project)
	if p != nil {
		if p.effectiveCache == nil {
			p.effectiveCache = map[string]ontology.Effective{}
		}
		p.effectiveCache[project] = eff
	}
	return eff
}

func (p *prepared) effectiveOntology(project string) ontology.Effective {
	if p == nil || p.writer == nil {
		return ontology.Effective{}
	}
	return p.writer.effectiveOntology(p, project)
}

// applyFormatGEffects executes planned Edition-2 Format-G effects
// (stamp_start, clear_close, stamp_close, record_first_reason, clear_reason,
// append_close_comment, acquire_lease, release_lease, emit_event) on Format-G
// stores. When no written bead uses Format-G mode, it returns handled=false so
// pre-G writers run their existing lifecycle and lease code untouched.
func (w *Writer) applyFormatGEffects(p *prepared, by model.PrincipalRef, meta model.WriteMeta, stamp time.Time) (bool, error) {
	anyG := false
	for _, pending := range p.writes {
		if pending.kind == "memory" || pending.deleted {
			continue
		}
		if w.effectiveOntology(p, pending.doc.Project).Edition2Mode() {
			anyG = true
			break
		}
	}
	if !anyG {
		return false, nil
	}
	ttl := model.Natural64(uint64(w.cfg.claimTTL / time.Millisecond))
	for _, value := range p.writes {
		if value.kind == "memory" || value.deleted {
			continue
		}
		effective := w.effectiveOntology(p, value.doc.Project)
		if !effective.Edition2Mode() {
			if err := w.applyLegacyWriteEffects(p, value, by, meta, stamp, ttl); err != nil {
				return true, err
			}
			continue
		}
		method := p.lifecycleMethod(value)
		action := ""
		if meta.Method == TypedActionMethod {
			method = TypedActionMethod
			action = meta.Action
		}
		if isClaim(method) && p.proposal.SameClaim {
			continue
		}
		var beforeStatus string
		if len(value.before) != 0 {
			before, err := DecodeDocument(value.before)
			if err != nil {
				return true, err
			}
			beforeStatus, _ = before.Fields["status"].(string)
		}
		afterStatus, _ := value.doc.Fields["status"].(string)
		newReason := false
		if method == "bead.close" {
			for _, change := range p.proposal.Changes {
				if change.Resource.Ref == value.ref && (change.Op.Kind == model.OpComment || (change.Op.Kind == model.OpClose && change.Op.Close != nil && change.Op.Close.Reason != "")) {
					newReason = true
					break
				}
			}
		}
		effects, err := effective.GPlanEffects(value.doc.Type, method, action, beforeStatus, afterStatus, newReason)
		if err != nil {
			// Non-transition methods (create, update, comment, link, etc.) have no planned transition effects.
			continue
		}
		for _, ef := range effects {
			switch ef.Op {
			case edition2.EffectStampStart:
				startedAt := stamp
				value.doc.StartedAt = &startedAt
				value.setBy["startedAt"] = "core"
			case edition2.EffectClearClose:
				if value.doc.ClosedAt != nil {
					value.doc.ClosedAt = nil
					value.setBy["closedAt"] = "core"
				}
			case edition2.EffectStampClose:
				closedAt := stamp
				value.doc.ClosedAt = &closedAt
				value.setBy["closedAt"] = "core"
			case edition2.EffectRecordFirstReason:
				if value.doc.CloseReason == nil || !p.closes[value.ref.ID] {
					reason := ""
					for _, change := range p.proposal.Changes {
						if change.Resource.Ref == value.ref && change.Op.Kind == model.OpComment && change.Op.Comment != nil {
							reason = change.Op.Comment.Body
							break
						}
					}
					value.doc.CloseReason = &reason
					value.setBy["closeReason"] = "request"
				}
			case edition2.EffectClearReason:
				if value.doc.CloseReason != nil {
					value.doc.CloseReason = nil
					value.setBy["closeReason"] = "core"
				}
			case edition2.EffectAppendCloseComment:
				// Comment addition is already prepared by OpComment or prepareClose.
			case edition2.EffectAcquireLease:
				value.doc.Lease = &ClaimLease{Principal: by, Agent: meta.AgentLabel, ExpiresAt: stamp.Add(w.cfg.claimTTL), TtlMs: ttl, Epoch: model.Natural64(w.lease.Epoch())}
				value.setBy["lease"] = "request"
			case edition2.EffectReleaseLease:
				value.doc.Lease = nil
				value.setBy["lease"] = "request"
			case edition2.EffectEmitEvent:
				if ef.Event != "" {
					if p.emittedEvents == nil {
						p.emittedEvents = map[string][]string{}
					}
					p.emittedEvents[value.ref.ID] = append(p.emittedEvents[value.ref.ID], ef.Event)
				}
			}
		}
	}
	return true, nil
}

func (w *Writer) applyLegacyWriteEffects(p *prepared, value *pending, by model.PrincipalRef, meta model.WriteMeta, stamp time.Time, ttl model.Natural) error {
	method := p.lifecycleMethod(value)
	if isSlot(method) && !(isClaim(method) && p.proposal.SameClaim) {
		var beforeStatus string
		var beforeClosed bool
		if len(value.before) != 0 {
			before, err := DecodeDocument(value.before)
			if err != nil {
				return err
			}
			beforeStatus, _ = before.Fields["status"].(string)
			beforeClosed = w.closedDocument(before)
		}
		afterStatus, _ := value.doc.Fields["status"].(string)
		if beforeStatus != afterStatus {
			switch method {
			case "bead.claim", "bead.claimNext":
				startedAt := stamp
				value.doc.StartedAt = &startedAt
				value.setBy["startedAt"] = "core"
				if value.doc.ClosedAt != nil {
					value.doc.ClosedAt = nil
					value.setBy["closedAt"] = "core"
				}
			case "bead.close":
				if !beforeClosed {
					if value.doc.CloseReason == nil || !p.closes[value.ref.ID] {
						reason := ""
						for _, change := range p.proposal.Changes {
							if change.Resource.Ref == value.ref && change.Op.Kind == model.OpComment {
								reason = change.Op.Comment.Body
								break
							}
						}
						value.doc.CloseReason = &reason
						value.setBy["closeReason"] = "request"
					}
					closedAt := stamp
					value.doc.ClosedAt = &closedAt
					value.setBy["closedAt"] = "core"
				}
			case "bead.fail", "bead.cancel":
				closedAt := stamp
				value.doc.ClosedAt = &closedAt
				value.setBy["closedAt"] = "core"
			case "bead.reopen", "bead.release", "bead.defer":
				if value.doc.CloseReason != nil {
					value.doc.CloseReason = nil
					value.setBy["closeReason"] = "core"
				}
				if value.doc.ClosedAt != nil {
					value.doc.ClosedAt = nil
					value.setBy["closedAt"] = "core"
				}
			}
		}
	}
	if isClaim(meta.Method) && !p.proposal.SameClaim {
		value.doc.Lease = &ClaimLease{Principal: by, Agent: meta.AgentLabel, ExpiresAt: stamp.Add(w.cfg.claimTTL), TtlMs: ttl, Epoch: model.Natural64(w.lease.Epoch())}
		value.setBy["lease"] = "request"
	} else if isSlot(method) && !isClaim(method) {
		value.doc.Lease = nil
		value.setBy["lease"] = "request"
	}
	return nil
}

// isFormatGDAGParentChild reports whether parent-child is explicitly declared
// as a DAG hierarchy on a pure Format-G catalog.
func isFormatGDAGParentChild(effective ontology.Effective) bool {
	if !effective.Edition2Mode() || effective.GCompatibility() != nil {
		return false
	}
	edge, ok := effective.Edition2G().EdgeKinds["parent-child"]
	return ok && edge.Hierarchy == edition2.HierarchyDAG
}

// checkFormatGLinkPairUnique implements Edition-2 pair_unique semantics on
// pure Format-G stores while preserving exact legacy global pair uniqueness on
// pre-G and lowered compatibility stores.
func checkFormatGLinkPairUnique(effective ontology.Effective, current *pending, kind string, to model.Ref, targetKind model.LinkTargetKind, opKind model.OpKind) (int, string, error) {
	pureG := effective.Edition2Mode() && effective.GCompatibility() == nil
	var cat *edition2.Catalog
	var edgeDef edition2.EdgeKind
	var edgeDeclared bool
	if pureG {
		cat = effective.Edition2G()
		edgeDef, edgeDeclared = cat.EdgeKinds[kind]
	}
	found := -1
	conflictingKind := ""
	for i, link := range current.doc.Links {
		storedTargetKind, e := link.TargetKind.Normalized()
		if e != nil {
			return -1, "", failure("ontology_guard_failed", "invalid stored link target kind")
		}
		if storedTargetKind != targetKind || link.To.ID != to.ID {
			continue
		}
		if link.Kind == kind {
			found = i
			continue
		}
		if pureG && edgeDeclared {
			otherDef, otherDecl := cat.EdgeKinds[link.Kind]
			conflict := false
			switch edgeDef.PairUnique {
			case "", edition2.PairUniqueNone, edition2.PairUniqueKind:
				// Parallel edges of distinct kinds are admitted unless the other edge
				// belongs to an undeclared legacy conflict.
				conflict = false
			default:
				// Named pair uniqueness group: unique across all kinds sharing the group.
				conflict = otherDecl && otherDef.PairUnique == edgeDef.PairUnique
			}
			if !conflict {
				continue
			}
		}
		conflictingKind = link.Kind
		if opKind == model.OpLink {
			return -1, conflictingKind, failure("ontology_guard_failed", fmt.Sprintf("dependency endpoints already have link kind %s", link.Kind))
		}
	}
	return found, conflictingKind, nil
}

// isPureFormatGWrite reports whether any bead touched by this prepared batch
// runs on a pure Format-G catalog (without compatibility lowering).
func (p *prepared) isPureFormatGWrite() bool {
	for _, pending := range p.writes {
		if pending.kind == "memory" {
			continue
		}
		e := p.effectiveOntology(pending.doc.Project)
		if e.Edition2Mode() && e.GCompatibility() == nil {
			return true
		}
	}
	return false
}

// hasFormatGStructuralEdges reports whether any bead in this prepared batch
// runs on a Format-G catalog that declares edge_kinds.
func (p *prepared) hasFormatGStructuralEdges() bool {
	for _, pending := range p.writes {
		if pending.kind == "memory" {
			continue
		}
		e := p.effectiveOntology(pending.doc.Project)
		if e.Edition2Mode() && len(e.Edition2G().EdgeKinds) > 0 {
			return true
		}
	}
	return false
}

// detachFormatGDeletedEdges enforces Edition-2 on_delete (restrict vs detach)
// for deleted beads on pure Format-G stores. For on_delete: detach, outgoing
// edges vanish with the deleted node and incoming edges on live nodes are
// detached atomically in the same write transaction.
func (p *prepared) detachFormatGDeletedEdges(ctx context.Context, docs map[string]Document) error {
	deleted := map[string]*pending{}
	for id, pending := range p.writes {
		if pending.kind == "memory" || !pending.deleted {
			continue
		}
		deleted[id] = pending
	}
	if len(deleted) == 0 {
		return nil
	}
	// 1. Outgoing links on deleted nodes.
	for _, pending := range deleted {
		eff := p.effectiveOntology(pending.doc.Project)
		cat := eff.Edition2G()
		for _, link := range pending.doc.Links {
			if cat != nil {
				if edgeDef, ok := cat.EdgeKinds[link.Kind]; ok && edgeDef.OnDelete == edition2.OnDeleteDetach {
					continue
				}
			}
			return failure("ontology_guard_failed", "unlink outgoing edges before deletion")
		}
		if pending.doc.Parent != nil {
			if cat != nil {
				if edgeDef, ok := cat.EdgeKinds["parent-child"]; ok && edgeDef.OnDelete == edition2.OnDeleteDetach {
					continue
				}
			}
			// Canonical Parent on a deleted node is cleared with the node itself,
			// unless restricted by an incoming edge check on another node.
		}
	}
	// 2. Incoming local edges on live nodes pointing to any deleted node.
	liveIDs := slices.Sorted(maps.Keys(docs))
	for _, id := range liveIDs {
		doc := docs[id]
		eff := p.effectiveOntology(doc.Project)
		cat := eff.Edition2G()
		needsDetach := false
		if doc.Parent != nil && deleted[doc.Parent.ID] != nil {
			if cat != nil && cat.EdgeKinds["parent-child"].OnDelete == edition2.OnDeleteDetach {
				needsDetach = true
			} else {
				return failure("ontology_guard_failed", "unlink all incoming and outgoing edges before deletion")
			}
		}
		for _, link := range doc.Links {
			if link.TargetKind == model.LinkTargetExternal || deleted[link.To.ID] == nil {
				continue
			}
			if cat != nil && cat.EdgeKinds[link.Kind].OnDelete == edition2.OnDeleteDetach {
				needsDetach = true
				continue
			}
			return failure("ontology_guard_failed", "unlink all incoming and outgoing edges before deletion")
		}
		if !needsDetach {
			continue
		}
		// Atomically load and update the referencing live node in p.writes so it
		// is locked, validated, and committed together with the deletion.
		targetPending, exists := p.writes[id]
		if !exists {
			loaded, err := p.loadBeadForDetach(ctx, model.RefByID(id, model.Natural64(0)))
			if err != nil {
				return err
			}
			targetPending = loaded
		}
		if targetPending.doc.Parent != nil && deleted[targetPending.doc.Parent.ID] != nil {
			targetPending.doc.Parent = nil
			targetPending.doc.ParentMetadata = nil
			targetPending.setBy["parent"] = "core"
		}
		kept := targetPending.doc.Links[:0]
		for _, link := range targetPending.doc.Links {
			if link.TargetKind != model.LinkTargetExternal && deleted[link.To.ID] != nil {
				continue
			}
			kept = append(kept, link)
		}
		targetPending.doc.Links = kept
		targetPending.setBy["links"] = "core"
		docs[id] = targetPending.doc
	}
	return nil
}

func (p *prepared) loadBeadForDetach(ctx context.Context, ref model.Ref) (*pending, error) {
	rows, err := p.snapshot.Get(ctx, []model.Ref{ref})
	if err != nil {
		return nil, err
	}
	if len(rows) != 1 || rows[0].Kind != "bead" {
		return nil, failure("internal_error", "missing bead during on_delete detach")
	}
	r := rows[0]
	doc, err := DecodeDocument(r.Body)
	if err != nil || doc.ID != ref.ID {
		return nil, failure("internal_error", "invalid bead during on_delete detach")
	}
	entry := &pending{
		ref:       ref,
		kind:      "bead",
		doc:       doc,
		priorName: doc.Name,
		priorSlug: slugText(doc.Slug),
		before:    append(json.RawMessage(nil), r.Body...),
		revision:  r.Revision,
		setBy:     map[string]string{},
	}
	p.writes[ref.ID] = entry
	return entry, nil
}

// validateFormatGStructuralEdges enforces all Edition-2 edge_kinds structural
// declarations across the complete post-image graph: source_types,
// target_types, target_arms, hierarchy (single_parent/dag), acyclic (bool and
// named groups), pair_unique (none/kind/named groups), and local endpoint
// existence.
func (p *prepared) validateFormatGStructuralEdges(ctx context.Context, docs map[string]Document) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// Collect directed adjacency per edge kind and per named acyclic group.
	acyclicByKind := map[string]map[string][]string{}
	acyclicByGroup := map[string]map[string][]string{}

	ids := slices.Sorted(maps.Keys(docs))
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return err
		}
		doc := docs[id]
		eff := p.effectiveOntology(doc.Project)
		if !eff.Edition2Mode() {
			continue
		}
		cat := eff.Edition2G()
		singleParentCounts := map[string]int{}
		seenPairsByKind := map[[3]string]bool{}
		seenPairsByGroup := map[[3]string]bool{}

		type edgeItem struct {
			kind       string
			to         model.Ref
			targetKind model.LinkTargetKind
		}
		items := make([]edgeItem, 0, len(doc.Links)+1)
		parentRepresented := false
		for _, link := range doc.Links {
			tk, err := link.TargetKind.Normalized()
			if err != nil || !validDependencyKind(link.Kind) || model.ValidateLinkTarget(tk, link.To) != nil {
				return failure("ontology_guard_failed", "invalid edge link target")
			}
			if doc.Parent != nil && tk != model.LinkTargetExternal && link.Kind == "parent-child" && link.To.ID == doc.Parent.ID {
				parentRepresented = true
			}
			items = append(items, edgeItem{kind: link.Kind, to: link.To, targetKind: tk})
		}
		if doc.Parent != nil && !parentRepresented {
			items = append(items, edgeItem{kind: "parent-child", to: *doc.Parent, targetKind: model.LinkTargetLocal})
		}

		for _, item := range items {
			edgeDef, declared := cat.EdgeKinds[item.kind]
			if !declared {
				// On pure-G stores, check local endpoint existence even for undeclared kinds.
				if item.targetKind != model.LinkTargetExternal {
					if _, exists := docs[item.to.ID]; !exists {
						return failure("ontology_guard_failed", "unlink all incoming and outgoing edges before deletion")
					}
				}
				continue
			}
			if edgeDef.Archived {
				return failure("invalid_params", fmt.Sprintf("edge kind %q is archived", item.kind))
			}
			// 1. source_types
			if len(edgeDef.SourceTypes) > 0 && !slices.Contains(edgeDef.SourceTypes, doc.Type) {
				return failure("ontology_guard_failed", fmt.Sprintf("edge kind %q does not admit source type %q", item.kind, doc.Type))
			}
			// 2. target_arms
			arm := "local"
			if item.targetKind == model.LinkTargetExternal {
				arm = "external"
			}
			if len(edgeDef.TargetArms) > 0 && !slices.Contains(edgeDef.TargetArms, arm) {
				return failure("ontology_guard_failed", fmt.Sprintf("edge kind %q does not admit target arm %q", item.kind, arm))
			}
			// 3. Local target existence, target_types, hierarchy & acyclicity
			if item.targetKind != model.LinkTargetExternal {
				if item.to.ID == id {
					return failure("ontology_guard_failed", "self-links are refused")
				}
				targetDoc, exists := docs[item.to.ID]
				if !exists {
					return failure("ontology_guard_failed", "unlink all incoming and outgoing edges before deletion")
				}
				if len(edgeDef.TargetTypes) > 0 && !slices.Contains(edgeDef.TargetTypes, targetDoc.Type) {
					return failure("ontology_guard_failed", fmt.Sprintf("edge kind %q does not admit target type %q", item.kind, targetDoc.Type))
				}
				if edgeDef.Hierarchy == edition2.HierarchySingleParent {
					singleParentCounts[item.kind]++
					if singleParentCounts[item.kind] > 1 {
						return failure("ontology_guard_failed", fmt.Sprintf("single_parent hierarchy %q allows at most one parent", item.kind))
					}
				}
				if (edgeDef.Acyclic != nil && edgeDef.Acyclic.Enabled) || edgeDef.Hierarchy != "" {
					if acyclicByKind[item.kind] == nil {
						acyclicByKind[item.kind] = map[string][]string{}
					}
					acyclicByKind[item.kind][id] = append(acyclicByKind[item.kind][id], item.to.ID)
				}
				if edgeDef.Acyclic != nil && edgeDef.Acyclic.Group != "" {
					grp := edgeDef.Acyclic.Group
					if acyclicByGroup[grp] == nil {
						acyclicByGroup[grp] = map[string][]string{}
					}
					acyclicByGroup[grp][id] = append(acyclicByGroup[grp][id], item.to.ID)
				}
			}
			// 4. pair_unique
			if edgeDef.PairUnique != "" && edgeDef.PairUnique != edition2.PairUniqueNone {
				if edgeDef.PairUnique == edition2.PairUniqueKind {
					key := [3]string{item.kind, string(item.targetKind), item.to.ID}
					if seenPairsByKind[key] {
						return failure("ontology_guard_failed", fmt.Sprintf("duplicate edge of kind %q to %q", item.kind, item.to.ID))
					}
					seenPairsByKind[key] = true
				} else {
					key := [3]string{edgeDef.PairUnique, string(item.targetKind), item.to.ID}
					if seenPairsByGroup[key] {
						return failure("ontology_guard_failed", fmt.Sprintf("edge kind %q violates pair_unique group %q to %q", item.kind, edgeDef.PairUnique, item.to.ID))
					}
					seenPairsByGroup[key] = true
				}
			}
		}
	}

	// 5. Acyclicity checks (per-kind and per-named-group).
	for _, kind := range slices.Sorted(maps.Keys(acyclicByKind)) {
		if err := checkDirectedAcyclic(ctx, acyclicByKind[kind], kind); err != nil {
			return err
		}
	}
	for _, grp := range slices.Sorted(maps.Keys(acyclicByGroup)) {
		if err := checkDirectedAcyclic(ctx, acyclicByGroup[grp], grp); err != nil {
			return err
		}
	}
	return nil
}

func checkDirectedAcyclic(ctx context.Context, adj map[string][]string, label string) error {
	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	color := make(map[string]int, len(adj))
	var dfs func(node string) error
	dfs = func(node string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		switch color[node] {
		case visiting:
			return failure("ontology_guard_failed", fmt.Sprintf("acyclic edge constraint %q would form a cycle", label))
		case visited:
			return nil
		}
		color[node] = visiting
		for _, next := range adj[node] {
			if err := dfs(next); err != nil {
				return err
			}
		}
		color[node] = visited
		return nil
	}
	nodes := make([]string, 0, len(adj))
	for n := range adj {
		nodes = append(nodes, n)
	}
	sort.Strings(nodes)
	for _, n := range nodes {
		if color[n] == unvisited {
			if err := dfs(n); err != nil {
				return err
			}
		}
	}
	return nil
}

// validEmittedDurableEvent maps a Format-G emit_event name to a core
// model.DurableEventType if it matches a valid patch-compatible core event.
func validEmittedDurableEvent(name string) (model.DurableEventType, bool) {
	switch model.DurableEventType(name) {
	case model.EventBeadClaimed, model.EventBeadReleased, model.EventBeadClosed,
		model.EventBeadFailed, model.EventBeadCanceled, model.EventBeadReopened,
		model.EventBeadDeferred, model.EventBeadUpdated:
		return model.DurableEventType(name), true
	default:
		return "", false
	}
}

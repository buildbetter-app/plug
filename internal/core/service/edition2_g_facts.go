package service

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
)

const maxSatisfiedRecursionDepth = 32

type servicePermContext struct {
	proposal   port.ProposedChange
	change     port.Change
	method     string
	fromStatus string
	toStatus   string
}

// serviceFactSource implements edition2.FactSource backed by the service's
// tracked SnapshotReader and atomic post-image graph.
type serviceFactSource struct {
	ctx                   context.Context
	o                     *Ontology
	doc                   pipeline.Document
	graph                 map[string]storedBead
	reader                port.SnapshotReader
	perm                  *servicePermContext
	checkReadyAncestors   bool
	checkProviderChildren bool
	depth                 int

	permEvaluated      bool
	permAuthzInstalled bool
	permAllowed        *bool
	permErr            error
}

var _ edition2.FactSource = (*serviceFactSource)(nil)

func (f *serviceFactSource) ObserveEdges(q edition2.EdgeQuery) ([]edition2.EdgeObservation, bool, error) {
	if f == nil || f.graph == nil {
		return nil, false, nil
	}
	maxDepth := q.MaxDepth
	if maxDepth < 1 {
		maxDepth = 1
	}
	visited := map[string]bool{f.doc.ID: true}
	var results []edition2.EdgeObservation

	type frontierItem struct {
		id    string
		depth int
	}
	queue := []frontierItem{{id: f.doc.ID, depth: 0}}

	// Precompute sorted IDs once for deterministic incoming-edge traversal.
	var allIDs []string
	if q.Direction == edition2.DirectionIn {
		allIDs = sortedIDs(f.graph)
	}

	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		if curr.depth >= maxDepth {
			continue
		}
		switch q.Direction {
		case edition2.DirectionOut:
			row, exists := f.graph[curr.id]
			if !exists {
				if curr.id == f.doc.ID {
					row = storedBead{doc: f.doc}
				} else {
					continue
				}
			}
			for _, edge := range outgoingLocalEdgesOfKind(row.doc, q.Relation) {
				targetRow, ok := f.graph[edge.toID]
				if !ok {
					continue
				}
				obs := edition2.EdgeObservation{
					Relation:   q.Relation,
					Direction:  q.Direction,
					TargetType: targetRow.doc.Type,
					TargetRow:  f.edition2Row(targetRow.doc),
					Properties: edge.props,
				}
				if len(q.TargetTypes) == 0 || slices.Contains(q.TargetTypes, targetRow.doc.Type) {
					results = append(results, obs)
				}
				if !visited[edge.toID] {
					visited[edge.toID] = true
					queue = append(queue, frontierItem{id: edge.toID, depth: curr.depth + 1})
				}
			}
		case edition2.DirectionIn:
			for _, srcID := range allIDs {
				srcRow := f.graph[srcID]
				for _, edge := range outgoingLocalEdgesOfKind(srcRow.doc, q.Relation) {
					if edge.toID != curr.id {
						continue
					}
					obs := edition2.EdgeObservation{
						Relation:   q.Relation,
						Direction:  q.Direction,
						TargetType: srcRow.doc.Type,
						TargetRow:  f.edition2Row(srcRow.doc),
						Properties: edge.props,
					}
					if len(q.TargetTypes) == 0 || slices.Contains(q.TargetTypes, srcRow.doc.Type) {
						results = append(results, obs)
					}
					if !visited[srcID] {
						visited[srcID] = true
						queue = append(queue, frontierItem{id: srcID, depth: curr.depth + 1})
					}
				}
			}
		default:
			return nil, false, nil
		}
	}
	return results, true, nil
}

type localEdgeTarget struct {
	toID  string
	props map[string]any
}

func outgoingLocalEdgesOfKind(doc pipeline.Document, kind string) []localEdgeTarget {
	var out []localEdgeTarget
	parentSeen := false
	for _, link := range doc.Links {
		if link.TargetKind == model.LinkTargetExternal || link.Kind != kind {
			continue
		}
		if kind == "parent-child" && doc.Parent != nil && link.To.ID == doc.Parent.ID {
			parentSeen = true
		}
		out = append(out, localEdgeTarget{toID: link.To.ID, props: decodeLinkPropsMap(link.Properties)})
	}
	if kind == "parent-child" && doc.Parent != nil && !parentSeen {
		out = append(out, localEdgeTarget{toID: doc.Parent.ID})
	}
	return out
}

func decodeLinkPropsMap(props model.LinkProperties) map[string]any {
	if len(props) == 0 {
		return nil
	}
	out := make(map[string]any, len(props))
	for k, raw := range props {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err == nil {
			out[k] = v
		}
	}
	return out
}

func (f *serviceFactSource) edition2Row(doc pipeline.Document) edition2.Row {
	eff := f.o.effective(doc.Project)
	st := nodeState(eff, doc)
	return edition2.Row{
		ID:                doc.ID,
		Type:              doc.Type,
		Status:            st.Status,
		Name:              doc.Name,
		Fields:            st.Fields,
		ProjectedTemplate: st.Template,
	}
}

func (f *serviceFactSource) ObserveSatisfied(relation string) (edition2.Truth, bool, error) {
	if f == nil || f.graph == nil {
		return edition2.Unknown, false, nil
	}
	if f.depth >= maxSatisfiedRecursionDepth {
		return edition2.False, true, nil
	}
	eff := f.o.effective(f.doc.Project)
	cat := eff.Edition2G()
	if cat == nil {
		return edition2.Unknown, false, nil
	}
	edgeDef, ok := cat.EdgeKinds[relation]
	if !ok || edgeDef.Satisfaction == "" {
		return edition2.Unknown, false, nil
	}
	guard, ok := cat.Guards[edgeDef.Satisfaction]
	if !ok {
		return edition2.Unknown, false, nil
	}
	anyUnknown := false
	// Evaluate every outgoing edge of this relation on the subject.
	parentSeen := false
	for _, link := range f.doc.Links {
		if link.Kind != relation {
			continue
		}
		if link.TargetKind == model.LinkTargetExternal {
			// External edges cannot be verified satisfied.
			return edition2.False, true, nil
		}
		if relation == "parent-child" && f.doc.Parent != nil && link.To.ID == f.doc.Parent.ID {
			parentSeen = true
		}
		res, err := f.evalTargetSatisfaction(cat, edgeDef.Satisfaction, guard, link.To.ID)
		if err != nil {
			return edition2.Unknown, false, err
		}
		if res == edition2.False {
			return edition2.False, true, nil
		}
		if res == edition2.Unknown {
			anyUnknown = true
		}
	}
	if relation == "parent-child" && f.doc.Parent != nil && !parentSeen {
		res, err := f.evalTargetSatisfaction(cat, edgeDef.Satisfaction, guard, f.doc.Parent.ID)
		if err != nil {
			return edition2.Unknown, false, err
		}
		if res == edition2.False {
			return edition2.False, true, nil
		}
		if res == edition2.Unknown {
			anyUnknown = true
		}
	}
	// Evaluate bounded hierarchy propagation if declared on this edge kind.
	for _, prop := range edgeDef.Propagation {
		propGuard, ok := cat.Guards[prop.Guard]
		if !ok {
			return edition2.Unknown, false, nil
		}
		res, err := f.evalPropagation(cat, prop, propGuard)
		if err != nil {
			return edition2.Unknown, false, err
		}
		if res == edition2.False {
			return edition2.False, true, nil
		}
		if res == edition2.Unknown {
			anyUnknown = true
		}
	}
	if anyUnknown {
		return edition2.Unknown, true, nil
	}
	return edition2.True, true, nil
}

func (f *serviceFactSource) evalTargetSatisfaction(sourceCat *edition2.Catalog, guardID string, guard edition2.Predicate, targetID string) (edition2.Truth, error) {
	targetRow, exists := f.graph[targetID]
	if !exists {
		return edition2.False, nil
	}
	targetEff := f.o.effective(targetRow.doc.Project)
	evalCat := sourceCat
	evalGuard := guard
	if targetCat := targetEff.Edition2G(); targetCat != nil {
		if g, ok := targetCat.Guards[guardID]; ok {
			evalCat = targetCat
			evalGuard = g
		}
	}
	childFacts := &serviceFactSource{
		ctx:   f.ctx,
		o:     f.o,
		doc:   targetRow.doc,
		graph: f.graph,
		depth: f.depth + 1,
	}
	return evalCat.EvalPredicateWithFacts(targetRow.doc.Type, evalGuard, f.edition2Row(targetRow.doc), childFacts)
}

func (f *serviceFactSource) evalPropagation(cat *edition2.Catalog, prop edition2.EdgePropagation, guard edition2.Predicate) (edition2.Truth, error) {
	maxDepth := prop.MaxDepth
	if maxDepth < 1 {
		return edition2.True, nil
	}
	visited := map[string]bool{f.doc.ID: true}
	type item struct {
		doc   pipeline.Document
		depth int
	}
	queue := []item{{doc: f.doc, depth: 0}}
	anyUnknown := false
	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		if curr.depth >= maxDepth {
			continue
		}
		for _, edge := range outgoingLocalEdgesOfKind(curr.doc, prop.Hierarchy) {
			if visited[edge.toID] {
				continue
			}
			visited[edge.toID] = true
			ancestor, exists := f.graph[edge.toID]
			if !exists {
				return edition2.False, nil
			}
			ancEff := f.o.effective(ancestor.doc.Project)
			evalCat := cat
			evalGuard := guard
			if ancCat := ancEff.Edition2G(); ancCat != nil {
				if g, ok := ancCat.Guards[prop.Guard]; ok {
					evalCat = ancCat
					evalGuard = g
				}
			}
			ancFacts := &serviceFactSource{
				ctx:   f.ctx,
				o:     f.o,
				doc:   ancestor.doc,
				graph: f.graph,
				depth: f.depth + 1,
			}
			val, err := evalCat.EvalPredicateWithFacts(ancestor.doc.Type, evalGuard, f.edition2Row(ancestor.doc), ancFacts)
			if err != nil {
				return edition2.Unknown, err
			}
			if val == edition2.False {
				return edition2.False, nil
			}
			if val == edition2.Unknown {
				anyUnknown = true
			}
			queue = append(queue, item{doc: ancestor.doc, depth: curr.depth + 1})
		}
	}
	if anyUnknown {
		return edition2.Unknown, nil
	}
	return edition2.True, nil
}

func (f *serviceFactSource) ObserveEvidence(kind string) (edition2.Truth, bool, error) {
	if f == nil {
		return edition2.Unknown, false, nil
	}
	// Ordinary Writer NEVER supplies GuardFacts.Gates observations!
	// Lowered GatesResolved guards use "gate_<kind>"; return uncovered so
	// EvalPredicateWithFacts fails closed with MissingObservationError.
	if strings.HasPrefix(kind, "gate_") {
		return edition2.Unknown, false, nil
	}
	for _, attachment := range f.doc.Attachments {
		if attachment.Kind == kind && (attachment.URI != "" || attachment.ContentRef != "") {
			return edition2.True, true, nil
		}
	}
	return edition2.False, true, nil
}

func (f *serviceFactSource) ensurePermission() {
	if f == nil || f.permEvaluated {
		return
	}
	f.permEvaluated = true
	f.o.mu.RLock()
	observer, configured := f.o.permissionObserver, f.o.permissionConfigured
	f.o.mu.RUnlock()
	if !configured {
		f.permAuthzInstalled = false
		return
	}
	f.permAuthzInstalled = true
	if observer == nil {
		// Authorizer installed without transition observer -> fail closed.
		return
	}
	if f.reader == nil || f.perm == nil {
		f.permErr = failure("authz_unavailable", "transition permission snapshot is unavailable")
		return
	}
	obs, err := observer(f.ctx, TransitionPermissionRequest{
		Principal:  f.perm.proposal.Principal,
		Resource:   f.perm.change.Resource,
		Project:    f.doc.Project,
		Type:       f.doc.Type,
		Method:     f.perm.method,
		Action:     "transition",
		FromStatus: f.perm.fromStatus,
		ToStatus:   f.perm.toStatus,
	}, f.reader)
	if err != nil {
		f.permErr = err
		return
	}
	f.permAuthzInstalled = obs.AuthzInstalled
	if obs.Permission != nil {
		v := *obs.Permission
		f.permAllowed = &v
	}
}

func (f *serviceFactSource) AuthzInstalled() bool {
	if f == nil {
		return false
	}
	f.ensurePermission()
	return f.permAuthzInstalled
}

func (f *serviceFactSource) ObservePermission() (*bool, error) {
	if f == nil {
		return nil, nil
	}
	f.ensurePermission()
	if f.permErr != nil {
		return nil, f.permErr
	}
	return f.permAllowed, nil
}

func (f *serviceFactSource) ObserveNoOpenChildren() (*bool, error) {
	if f == nil || f.graph == nil {
		return nil, nil
	}
	noChildren := f.o.noOpenChildren(f.doc, f.graph)
	if f.checkProviderChildren && workflowHasOpenChildren(f.ctx, f.doc.ID) {
		noChildren = false
	}
	return &noChildren, nil
}

func (f *serviceFactSource) ObserveNoOpenBlockers() (*bool, error) {
	if f == nil || f.graph == nil {
		return nil, nil
	}
	noBlockers, err := f.o.noOpenBlockers(f.doc, f.graph)
	if err != nil {
		return nil, err
	}
	if noBlockers && f.checkReadyAncestors {
		noBlockers, err = f.o.readyAncestors(f.doc, f.graph)
		if err != nil {
			return nil, err
		}
	}
	return &noBlockers, nil
}

func (o *Ontology) Edition2G(project string) *edition2.Catalog {
	return o.effective(project).Edition2G()
}

// graphNeededForGTransition reports whether evaluating action on stored (or
// any matching target_guard) references graph, satisfaction, child, or blocker
// facts.
func graphNeededForGTransition(e ontology.Effective, typ, action string) bool {
	cat := e.Edition2G()
	if cat == nil {
		return false
	}
	t, ok := cat.Types[typ]
	if !ok {
		return false
	}
	w, ok := cat.Workflows[t.Workflow]
	if !ok {
		return false
	}
	if act, ok := w.Actions[action]; ok {
		for _, id := range act.Guards {
			if predicateNeedsGraph(cat.Guards[id]) {
				return true
			}
		}
	}
	for _, rule := range w.TargetGuards {
		for _, id := range rule.Guards {
			if predicateNeedsGraph(cat.Guards[id]) {
				return true
			}
		}
	}
	return false
}

func predicateNeedsGraph(p edition2.Predicate) bool {
	switch p.Op {
	case edition2.OpEdgeQuantified, edition2.OpSatisfied, edition2.OpNoOpenChildren, edition2.OpNoOpenBlockers:
		return true
	case edition2.OpAllOf, edition2.OpAnyOf:
		for _, a := range p.Args {
			if predicateNeedsGraph(a) {
				return true
			}
		}
	case edition2.OpNot:
		return p.Arg != nil && predicateNeedsGraph(*p.Arg)
	}
	return false
}

func catalogNeedsCustomIncomingScan(cat *edition2.Catalog) bool {
	if cat == nil {
		return false
	}
	for _, g := range cat.Guards {
		if predicateNeedsCustomIncomingScan(g) {
			return true
		}
	}
	return false
}

func predicateNeedsCustomIncomingScan(p edition2.Predicate) bool {
	switch p.Op {
	case edition2.OpEdgeQuantified:
		return p.Direction == edition2.DirectionIn && p.Relation != "parent-child"
	case edition2.OpAllOf, edition2.OpAnyOf:
		for _, a := range p.Args {
			if predicateNeedsCustomIncomingScan(a) {
				return true
			}
		}
	case edition2.OpNot:
		return p.Arg != nil && predicateNeedsCustomIncomingScan(*p.Arg)
	}
	return false
}

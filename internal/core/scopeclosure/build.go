package scopeclosure

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"unicode/utf8"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
)

// Build interprets a complete final image from one pinned store view.
// A kind is never sufficient to confer membership; ordinary links of the
// same kind are ignored. Only the transaction supplying the complete inputs
// may publish the resulting commitment.
func Build(snapshot ontology.Snapshot, binding Binding, nodes []Node, edges []Edge, limits Limits) (Image, error) {
	return BuildContext(context.Background(), snapshot, binding, nodes, edges, limits)
}

// BuildContext honors the transaction or rehearsal's work deadline.
func BuildContext(ctx context.Context, snapshot ontology.Snapshot, binding Binding, nodes []Node, edges []Edge, limits Limits) (Image, error) {
	if !binding.valid() || snapshot.Digest() == "" || binding.Overlay != snapshot.EffectiveOverlay(binding.Overlay) {
		return Image{}, ErrCoverage
	}
	if limits.MaxDepth < 1 || limits.MaxRows < 1 || limits.MaxWork < 1 {
		return Image{}, ErrBudget
	}
	b := budget{Limits: limits, ctx: ctx}
	return buildPartition(ctx, snapshot, binding, nodes, edges, &b, true)
}

func buildPartition(ctx context.Context, snapshot ontology.Snapshot, binding Binding, nodes []Node, edges []Edge, b *budget, localClosure bool) (Image, error) {
	if err := b.use(len(nodes)); err != nil {
		return Image{}, err
	}
	if err := b.use(len(edges)); err != nil {
		return Image{}, err
	}
	sorted := append(make([]Node, 0, len(nodes)), nodes...)
	slices.SortFunc(sorted, func(a, b Node) int { return cmp.Compare(a.ID, b.ID) })
	byID := make(map[string]Node, len(sorted))
	for _, node := range sorted {
		if err := ctx.Err(); err != nil {
			return Image{}, err
		}
		if !validName(node.ID) || !validName(node.Type) || !utf8.ValidString(node.Overlay) || !utf8.ValidString(node.SourceOverlay) || !validName(node.Status) || !visible(node.Revision, binding.Revision) {
			return Image{}, fmt.Errorf("%w: invalid node or revision", ErrInvalid)
		}
		if _, ok := byID[node.ID]; ok {
			return Image{}, fmt.Errorf("%w: duplicate node %q", ErrInvalid, node.ID)
		}
		node.SourceOverlay = snapshot.EffectiveOverlay(node.SourceOverlay)
		byID[node.ID] = node
	}
	effective := snapshot.Effective(binding.Overlay)
	defs := effective.Document()
	relevant := make([]Edge, 0)
	for _, edge := range edges {
		if edge.Relation != "" {
			relevant = append(relevant, edge)
		}
	}
	slices.SortFunc(relevant, func(a, b Edge) int {
		return cmp.Or(cmp.Compare(a.Relation, b.Relation), cmp.Compare(a.Source, b.Source), cmp.Compare(a.Target, b.Target), cmp.Compare(a.Kind, b.Kind))
	})
	groups := map[string]map[string][]Edge{}
	for i, edge := range relevant {
		if err := ctx.Err(); err != nil {
			return Image{}, err
		}
		if i > 0 {
			prior := relevant[i-1]
			if edge.Relation == prior.Relation && edge.Source == prior.Source && edge.Target == prior.Target && edge.Kind == prior.Kind {
				return Image{}, fmt.Errorf("%w: duplicate relation endpoint", ErrInvalid)
			}
		}
		if !validName(edge.Kind) || !validName(edge.Relation) || !validName(edge.Source) || !validName(edge.Target) || !visible(edge.Revision, binding.Revision) {
			return Image{}, fmt.Errorf("%w: invalid edge or revision", ErrInvalid)
		}
		if err := model.ValidateLinkProperties(edge.Properties); err != nil {
			return Image{}, fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		if edge.Archived {
			continue
		}
		r, ok := defs.ScopeRelations[edge.Relation]
		if !ok || r.Archived || r.EdgeKind != edge.Kind {
			return Image{}, fmt.Errorf("%w: unknown relation or kind", ErrInvalid)
		}
		source, srcOK := byID[edge.Source]
		target, tgtOK := byID[edge.Target]
		if !srcOK || source.Archived || source.SourceOverlay != binding.Overlay || !slices.Contains(r.SourceTypes, source.Type) || !tgtOK || target.Archived {
			return Image{}, fmt.Errorf("%w: invalid endpoints of relation %q", ErrInvalid, edge.Relation)
		}
		targetRules := snapshot.Effective(target.SourceOverlay)
		if localClosure && r.Membership.AllowNestedScopes && target.SourceOverlay != binding.Overlay && targetRules.ScopeSource(edge.Relation, edge.Kind, target.Type) {
			// This partition does not own the target's outgoing edges. An empty
			// local list cannot certify the absence of more remote ancestors.
			return Image{}, fmt.Errorf("%w: nested membership requires another overlay", ErrCoverage)
		}
		active := false
		for _, t := range r.TargetScopeTypes {
			if targetRules.ActiveScope(t, target.Type, target.Status) && targetRules.AdmitsScopeNode(defs.ScopeTypes[t], target.Type, target.Status) {
				active = true
				break
			}
		}
		if !active {
			return Image{}, fmt.Errorf("%w: target is not an active declared scope", ErrInvalid)
		}
		if _, err := effective.CheckEdge(edge.Kind, edge.Properties); err != nil {
			return Image{}, fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		if groups[edge.Relation] == nil {
			groups[edge.Relation] = map[string][]Edge{}
		}
		groups[edge.Relation][edge.Source] = append(groups[edge.Relation][edge.Source], edge)
	}
	image := Image{Binding: binding, OntologyDigest: snapshot.Digest(), Rows: []Row{}, Overlays: []OverlayRow{}}
	if localClosure {
		digest, err := digest("plug/scope-closure/source/1", struct {
			Nodes []Node
			Edges []Edge
		}{sorted, relevant})
		if err != nil {
			return Image{}, err
		}
		image.SourceDigest = digest
	}
	names := make([]string, 0, len(defs.ScopeRelations))
	for name, r := range defs.ScopeRelations {
		if !r.Archived {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		r := defs.ScopeRelations[name]
		outgoing := groups[name]
		for _, source := range sorted {
			if err := b.use(1); err != nil {
				return Image{}, err
			}
			if source.Archived || snapshot.EffectiveOverlay(source.SourceOverlay) != binding.Overlay || !slices.Contains(r.SourceTypes, source.Type) {
				continue
			}
			if err := validateGroup(name, r.Membership, source.ID, outgoing[source.ID], byID, &image, b); err != nil {
				return Image{}, err
			}
		}
		if localClosure {
			if err := buildRows(name, r.EdgeKind, outgoing, &image, b, nil); err != nil {
				return Image{}, err
			}
		}
	}
	slices.SortFunc(image.Rows, func(a, b Row) int {
		return cmp.Or(cmp.Compare(a.Relation, b.Relation), cmp.Compare(a.Ancestor, b.Ancestor), cmp.Compare(a.Member, b.Member))
	})
	if err := ctx.Err(); err != nil {
		return Image{}, err
	}
	return image, nil
}

func validateGroup(relation string, rule ontology.ScopeMembership, source string, edges []Edge, nodes map[string]Node, image *Image, b *budget) error {
	if !rule.Active.Allows(len(edges)) {
		return fmt.Errorf("%w: active cardinality for %s/%s", ErrInvalid, relation, source)
	}
	for _, p := range rule.Predicates {
		if err := b.use(len(edges) + 1); err != nil {
			return err
		}
		count := 0
		for _, edge := range edges {
			if p.Matches(edge.Properties) {
				count++
			}
		}
		if count < p.Min || p.Max != nil && count > *p.Max {
			return fmt.Errorf("%w: predicate cardinality for %s/%s", ErrInvalid, relation, source)
		}
	}
	var common string
	for _, edge := range edges {
		if err := b.use(1); err != nil {
			return err
		}
		target := nodes[edge.Target]
		overlay := targetWorkflow(target)
		row := OverlayRow{Member: source, Relation: relation, Overlay: overlay}
		switch rule.Overlay.Mode {
		case ontology.ScopeOverlayFromPredicate:
			p := ontology.ScopePredicate{Property: rule.Overlay.Property, Equals: rule.Overlay.Equals}
			if !p.Matches(edge.Properties) {
				continue
			}
		case ontology.ScopeOverlaySelected:
			row.Target = target.ID
		case ontology.ScopeOverlayAllAgree:
			if common != "" {
				if common != overlay {
					return fmt.Errorf("%w: target overlays disagree for %s/%s", ErrInvalid, relation, source)
				}
				continue
			}
			common = overlay
		}
		if err := b.emit(); err != nil {
			return err
		}
		image.Overlays = append(image.Overlays, row)
	}
	return nil
}

// Process parents before members. Each distinct ancestor/member pair retains
// the shortest distance for reads and the longest for enforcing the nesting
// limit even when a shorter direct path also exists. Repeated DAG paths are
// merged at every node before propagation.
func buildRows(name, kind string, outgoing map[string][]Edge, image *Image, b *budget, nested func(string) bool) error {
	type distances struct{ shortest, longest int }
	parents := map[string]int{}
	children := map[string][]string{}
	for source, edges := range outgoing {
		parents[source] = len(edges)
		for _, e := range edges {
			if _, seen := parents[e.Target]; !seen {
				parents[e.Target] = 0
			}
			children[e.Target] = append(children[e.Target], source)
		}
	}
	var queue []string
	for id, n := range parents {
		if n == 0 {
			queue = append(queue, id)
		}
	}
	known := map[string]map[string]distances{}
	for next := 0; next < len(queue); next++ {
		parent := queue[next]
		for _, child := range children[parent] {
			if known[child] == nil {
				known[child] = map[string]distances{}
			}
			merge := func(id string, d distances) error {
				if err := b.use(1); err != nil {
					return err
				}
				if d.longest > b.MaxDepth {
					return fmt.Errorf("%w: nesting depth", ErrBudget)
				}
				old, seen := known[child][id]
				if seen {
					d.shortest = min(old.shortest, d.shortest)
					d.longest = max(old.longest, d.longest)
				} else if err := b.emit(); err != nil {
					return err
				}
				known[child][id] = d
				return nil
			}
			if err := merge(parent, distances{1, 1}); err != nil {
				return err
			}
			if nested == nil || nested(child) {
				for id, d := range known[parent] {
					if err := merge(id, distances{d.shortest + 1, d.longest + 1}); err != nil {
						return err
					}
				}
			}
			parents[child]--
			if parents[child] == 0 {
				queue = append(queue, child)
			}
		}
		for ancestor, d := range known[parent] {
			image.Rows = append(image.Rows, Row{Kind: kind, Relation: name, Ancestor: ancestor, Member: parent, Depth: d.shortest})
		}
		delete(known, parent)
	}
	if len(queue) != len(parents) {
		return fmt.Errorf("%w: relation %q", ErrCycle, name)
	}
	return nil
}

// ResolveOverlays authenticates each source's effective declaration partition
// from its outgoing memberships and separately bound target workflows. A
// candidate is admissible only if its own rules select it. Unknown workflow
// names use base declarations but retain their distinct membership identity.
func ResolveOverlays(ctx context.Context, snapshot ontology.Snapshot, binding Binding, nodes []Node, edges []Edge, limits Limits) (map[string]string, map[string]string, error) {
	return ResolveOverlaysWithStatus(ctx, snapshot, binding, nodes, edges, limits, nil)
}

// ResolveOverlaysWithStatus resolves provider lifecycle states through the
// member's selected workflow before validating active membership endpoints.
func ResolveOverlaysWithStatus(ctx context.Context, snapshot ontology.Snapshot, binding Binding, nodes []Node, edges []Edge, limits Limits, status func(Node, ontology.Effective) (string, error)) (map[string]string, map[string]string, error) {
	return ResolveOverlayImages(ctx, snapshot, binding, nodes, edges, limits, status, nil)
}

// ResolveOverlayImages visits each validated partition within the same
// traversal and budget used to resolve the member and target overlays.
func ResolveOverlayImages(ctx context.Context, snapshot ontology.Snapshot, binding Binding, nodes []Node, edges []Edge, limits Limits, status func(Node, ontology.Effective) (string, error), visit func(Image)) (map[string]string, map[string]string, error) {
	b := budget{Limits: limits, ctx: ctx}
	return resolveOverlays(ctx, snapshot, binding, nodes, edges, &b, status, nil, visit)
}

func resolveOverlays(ctx context.Context, snapshot ontology.Snapshot, binding Binding, nodes []Node, edges []Edge, b *budget, status func(Node, ontology.Effective) (string, error), point *policyPoint, visit func(Image)) (map[string]string, map[string]string, error) {
	if !binding.valid() || binding.Overlay != "" || snapshot.Digest() == "" {
		return nil, nil, ErrCoverage
	}
	if b.MaxDepth < 1 || b.MaxRows < 1 || b.MaxWork < 1 {
		return nil, nil, ErrBudget
	}
	if err := b.use(len(nodes)); err != nil {
		return nil, nil, err
	}
	if err := b.use(len(edges)); err != nil {
		return nil, nil, err
	}
	byID := make(map[string]Node, len(nodes))
	for _, n := range nodes {
		if _, exists := byID[n.ID]; exists {
			return nil, nil, fmt.Errorf("%w: duplicate source %q", ErrInvalid, n.ID)
		}
		byID[n.ID] = n
	}
	outgoing := map[string]map[string][]Edge{}
	for _, e := range edges {
		if e.Archived || e.Relation == "" {
			continue
		}
		s, srcOK := byID[e.Source]
		t, tgtOK := byID[e.Target]
		if !srcOK || s.Archived || !tgtOK || t.Archived {
			return nil, nil, fmt.Errorf("%w: missing active membership endpoint", ErrInvalid)
		}
		if outgoing[s.ID] == nil {
			outgoing[s.ID] = map[string][]Edge{}
		}
		outgoing[s.ID][e.Relation] = append(outgoing[s.ID][e.Relation], e)
	}

	// Load each declaration once, including scopes whose target binding is
	// independent of the overlay that governs them as members.
	documents := map[string]ontology.Document{}
	document := func(overlay string) ontology.Document {
		d, ok := documents[overlay]
		if !ok {
			d = snapshot.Effective(overlay).Document()
			documents[overlay] = d
		}
		return d
	}
	members, targets := map[string]string{}, map[string]string{}
	partitionNodes := map[string][]Node{}
	partitionEdges := map[string][]Edge{}
	for _, n := range nodes {
		if err := b.use(1); err != nil {
			return nil, nil, err
		}
		var selected string
		if len(outgoing[n.ID]) != 0 {
			var err error
			var selector *model.ScopeSelector
			if point != nil && point.member == n.ID {
				selector = point.selector
			}
			selected, err = resolveMemberOverlay(n, outgoing[n.ID], byID, snapshot, document, selector, b)
			if selector != nil && errors.Is(err, ErrCoverage) {
				point.usedAlternateTarget = true
				selected, err = directTargetOverlay(n, outgoing[n.ID], byID, snapshot, document, b, false)
			} else if point != nil && (point.member != n.ID || point.targetOnly) && errors.Is(err, ErrCoverage) {
				// A target's own activity can be interpreted if all admissible
				// choices of its parent workflow agree. This never supplies a
				// missing selector for an operation on the member itself.
				selected, err = directTargetOverlay(n, outgoing[n.ID], byID, snapshot, document, b, true)
			}
			if err != nil {
				return nil, nil, err
			}
		}
		members[n.ID] = selected
		n.SourceOverlay = snapshot.EffectiveOverlay(selected)
		if status != nil {
			value, err := status(n, snapshot.Effective(selected))
			if err != nil {
				return nil, nil, err
			}
			n.Status = value
		}
		byID[n.ID] = n
		partitionNodes[n.SourceOverlay] = append(partitionNodes[n.SourceOverlay], n)
		scopeTypes := document(n.SourceOverlay).ScopeTypes
		if err := b.use(len(scopeTypes)); err != nil {
			return nil, nil, err
		}
		for _, t := range scopeTypes {
			if !n.Archived && !t.Archived && t.NodeType == n.Type {
				targets[n.ID] = targetWorkflow(n)
				break
			}
		}
	}

	// Include all locally owned nodes, even those with no edges, and each
	// remote endpoint. This keeps zero-cardinality checks complete without
	// rescanning the full store once per overlay.
	external := map[string]map[string]bool{}
	for _, e := range edges {
		overlay := byID[e.Source].SourceOverlay
		partitionEdges[overlay] = append(partitionEdges[overlay], e)
		if _, ok := partitionNodes[overlay]; !ok {
			partitionNodes[overlay] = nil
		}
		t, ok := byID[e.Target]
		if !ok || t.SourceOverlay == overlay || external[overlay][t.ID] {
			continue
		}
		if external[overlay] == nil {
			external[overlay] = map[string]bool{}
		}
		external[overlay][t.ID] = true
		partitionNodes[overlay] = append(partitionNodes[overlay], t)
	}
	for overlay, local := range partitionNodes {
		binding.Overlay = overlay
		image, err := buildPartition(ctx, snapshot, binding, local, partitionEdges[overlay], b, point == nil)
		if err != nil {
			return nil, nil, err
		}
		if visit != nil {
			visit(image)
		}
	}
	if point != nil {
		if err := point.finish(byID, outgoing, snapshot, document, b); err != nil {
			return nil, nil, err
		}
	}
	return members, targets, nil
}

func targetWorkflow(n Node) string {
	if n.Overlay != "" {
		return n.Overlay
	}
	return n.ID
}

// Only a partition selected by its own final membership rules can govern
// this source. Distinct unconfigured workflow names still have distinct
// identities even though they share the base declaration partition.
func resolveMemberOverlay(n Node, groups map[string][]Edge, nodes map[string]Node, snapshot ontology.Snapshot, document func(string) ontology.Document, selector *model.ScopeSelector, b *budget) (string, error) {
	candidates := map[string]bool{"": true}
	for _, edges := range groups {
		for _, edge := range edges {
			candidates[snapshot.EffectiveOverlay(targetWorkflow(nodes[edge.Target]))] = true
		}
	}
	var selected string
	matches := 0
	for candidate := range candidates {
		trial := *b
		trial.rows = 0
		raw, err := selectMemberOverlay(n, document(candidate), groups, nodes, snapshot, candidate, selector, &trial)
		b.work = trial.work
		if errors.Is(err, ErrInvalid) {
			continue
		}
		if err != nil {
			return "", err
		}
		if snapshot.EffectiveOverlay(raw) == candidate {
			matches++
			selected = raw
		}
	}
	if matches != 1 {
		return "", fmt.Errorf("%w: %d self-consistent overlay bindings for %q", ErrCoverage, matches, n.ID)
	}
	return selected, nil
}

func selectMemberOverlay(n Node, doc ontology.Document, groups map[string][]Edge, nodes map[string]Node, snapshot ontology.Snapshot, candidate string, selector *model.ScopeSelector, b *budget) (string, error) {
	for _, name := range slices.Sorted(maps.Keys(groups)) {
		edges := groups[name]
		if err := b.use(len(edges) + 1); err != nil {
			return "", err
		}
		r, ok := doc.ScopeRelations[name]
		if !ok || r.Archived || !slices.Contains(r.SourceTypes, n.Type) {
			return "", ErrInvalid
		}
		for _, e := range edges {
			if e.Kind != r.EdgeKind {
				return "", ErrInvalid
			}
		}
	}
	image := Image{}
	for _, name := range slices.Sorted(maps.Keys(doc.ScopeRelations)) {
		r := doc.ScopeRelations[name]
		if err := b.use(1); err != nil {
			return "", err
		}
		if !r.Archived && slices.Contains(r.SourceTypes, n.Type) {
			if err := validateGroup(name, r.Membership, n.ID, groups[name], nodes, &image, b); err != nil {
				return "", err
			}
		}
	}
	var selected string
	explicit := map[string]bool{}
	for _, o := range image.Overlays {
		if o.Target != "" {
			if _, exists := explicit[o.Relation]; !exists {
				explicit[o.Relation] = false
			}
			if selector == nil {
				explicit[o.Relation] = explicit[o.Relation] || snapshot.EffectiveOverlay(o.Overlay) == candidate
				continue
			}
			if o.Target != selector.ID || !slices.Contains(doc.ScopeRelations[o.Relation].TargetScopeTypes, selector.Type) ||
				doc.ScopeTypes[selector.Type].NodeType != nodes[o.Target].Type {
				continue
			}
			explicit[o.Relation] = true
		}
		if selected != "" && selected != o.Overlay {
			return "", ErrInvalid
		}
		selected = o.Overlay
	}
	if len(explicit) > 0 {
		if selected != "" && snapshot.EffectiveOverlay(selected) != candidate {
			return "", ErrInvalid
		}
		for _, possible := range explicit {
			if !possible {
				return "", ErrInvalid
			}
		}
		if selector == nil {
			return "", fmt.Errorf("%w: explicit scope selection required for %q", ErrCoverage, n.ID)
		}
	}
	return selected, nil
}

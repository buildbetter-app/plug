package scopeclosure

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
)

// PolicyReader supplies one immutable branch-zero observation. ScopeBinding
// includes the workflow provider generation and the installed ontology digest.
// The reader authenticates and fences all contributing provider namespaces.
// A writer must track the same observations (including misses and empty edge
// groups) until commit. ScopeEdges must return the complete group for its
// source or an error, including when the group exceeds the supplied limit.
// ScopeNode returns the exact endpoint and its independently bound target
// workflow. A raw provider lifecycle can be mapped through the member's
// governing workflow by implementing ScopeStatus(Node, ontology.Effective).
type PolicyReader interface {
	ScopeBinding() (Binding, string)
	ScopeNode(context.Context, string) (Node, error)
	ScopeEdges(context.Context, string, int) ([]Edge, error)
}

type Policy struct {
	snapshot ontology.Snapshot
	binding  Binding
	reader   PolicyReader
	limits   Limits
}

func NewPolicy(snapshot ontology.Snapshot, binding Binding, reader PolicyReader, limits Limits) (*Policy, error) {
	if reader == nil || !binding.valid() || binding.Overlay != "" ||
		!visible(snapshot.MigrationRevision(), binding.OntologyRevision) {
		return nil, ErrCoverage
	}
	if limits.MaxWork < 1 || limits.MaxDepth < 1 || limits.MaxRows < 1 {
		return nil, ErrBudget
	}
	p := &Policy{snapshot: snapshot, binding: binding, reader: reader, limits: limits}
	if err := p.checkPin(); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *Policy) checkPin() error {
	binding, digest := p.reader.ScopeBinding()
	if binding != p.binding || digest == "" || digest != p.snapshot.Digest() {
		return ErrCoverage
	}
	return nil
}

// MemberPolicy always returns the raw workflow binding, including an
// unconfigured workflow that uses base declarations. Without an explicit
// selector, Scope is set only if the governing rules identify exactly one
// direct target. Sharing a workflow does not merge distinct grant identities.
type MemberPolicy struct {
	Overlay  string
	Scope    model.ScopeSelector
	Relation string
	Depth    int
	// PolicyNodes contains the sorted IDs consulted by this successful decision.
	PolicyNodes []string
}

type policyPoint struct {
	member              string
	usedAlternateTarget bool
	targetOnly          bool
	selector            *model.ScopeSelector
	node                Node
	target              Node
	result              MemberPolicy
}

// CreatePolicy describes the one-edge final group for a new member. Indexes
// are the edge kind's declarations used by the storage source projection.
type CreatePolicy struct {
	Overlay  string
	Target   Node
	Relation string
	Kind     string
	Indexes  []ontology.EdgePropertyIndex
	// PolicyNodes are the real endpoints whose membership or activity was consulted.
	PolicyNodes []string
}

type proposedMembership struct {
	sourceType, relation string
	properties           model.LinkProperties
	decision             CreatePolicy
}

// ForCreate validates a hypothetical new member before minting an ID. Empty
// relation selects the declared source/target type pair. Properties must be
// the final property image; the caller commits it with the node.
func (p *Policy) ForCreate(ctx context.Context, sourceType string, selector model.ScopeSelector, relation string, properties model.LinkProperties) (CreatePolicy, error) {
	if !validName(sourceType) || selector.Validate() != nil {
		return CreatePolicy{}, ErrInvalid
	}
	proposal := proposedMembership{sourceType: sourceType, relation: relation, properties: properties}
	point, err := p.resolve(ctx, policyPoint{member: selector.ID, selector: &selector}, &proposal)
	if err != nil {
		return CreatePolicy{}, err
	}
	proposal.decision.Overlay, proposal.decision.Target = point.result.Overlay, point.target
	proposal.decision.PolicyNodes = point.result.PolicyNodes
	return proposal.decision, nil
}

// Target validates an active scope by its declared selector key and immutable
// ID. The returned Overlay supplies workflows to members; SourceOverlay is the
// workflow governing this node as a member in its own right.
func (p *Policy) Target(ctx context.Context, scope model.ScopeSelector) (Node, error) {
	if scope.Validate() != nil {
		return Node{}, ErrInvalid
	}
	point, err := p.resolve(ctx, policyPoint{member: scope.ID, targetOnly: true}, nil)
	if err != nil {
		return Node{}, err
	}
	n := point.node
	if !p.snapshot.Effective(n.SourceOverlay).ActiveScope(scope.Type, n.Type, n.Status) {
		return Node{}, ErrInvalid
	}
	return n, nil
}

// Member proves the selected target's direct or declared nested membership.
// A selected overlay policy specifically requires a direct target of that
// rule. A nested ancestor may filter membership without changing an overlay
// determined by from_predicate or all_agree.
func (p *Policy) Member(ctx context.Context, id string, selector *model.ScopeSelector) (MemberPolicy, error) {
	if selector != nil && selector.Validate() != nil {
		return MemberPolicy{}, ErrInvalid
	}
	point, err := p.resolve(ctx, policyPoint{member: id, selector: selector}, nil)
	if err != nil {
		return MemberPolicy{}, err
	}
	return point.result, nil
}

func (p *Policy) resolve(ctx context.Context, point policyPoint, proposal *proposedMembership) (policyPoint, error) {
	id, selector := point.member, point.selector
	if !validName(id) {
		return policyPoint{}, ErrInvalid
	}
	if err := p.checkPin(); err != nil {
		return policyPoint{}, err
	}
	b := budget{ctx: ctx, Limits: p.limits}
	ids := []string{id}
	seen := map[string]bool{id: true}
	if selector != nil && !seen[selector.ID] {
		seen[selector.ID] = true
		ids = append(ids, selector.ID)
	}
	var nodes []Node
	var edges []Edge
	for i := 0; i < len(ids); i++ {
		if err := b.use(1); err != nil {
			return policyPoint{}, err
		}
		n, err := p.reader.ScopeNode(ctx, ids[i])
		if err != nil {
			return policyPoint{}, err
		}
		// An archived candidate can be outside an active selected scope.
		// Still validate its outgoing edges and the selected target before
		// reporting absence. Archived targets cannot govern an active edge.
		memberCandidate := i == 0 && selector != nil && selector.ID != id
		if n.ID != ids[i] || (n.Archived && !memberCandidate) || !validName(n.Type) || !visible(n.Revision, p.binding.Revision) {
			return policyPoint{}, ErrInvalid
		}
		n.SourceOverlay = "" // Resolved solely from its own memberships.
		nodes = append(nodes, n)
		group, err := p.reader.ScopeEdges(ctx, n.ID, b.MaxWork-b.work)
		if err != nil {
			return policyPoint{}, err
		}
		if err := b.use(len(group)); err != nil {
			return policyPoint{}, err
		}
		for _, e := range group {
			if e.Source != n.ID {
				return policyPoint{}, ErrInvalid
			}
			if e.Relation == "" {
				continue
			}
			edges = append(edges, e)
			if !e.Archived && !seen[e.Target] {
				if !validName(e.Target) {
					return policyPoint{}, ErrInvalid
				}
				seen[e.Target] = true
				ids = append(ids, e.Target)
			}
		}
	}
	var status func(Node, ontology.Effective) (string, error)
	if provider, ok := p.reader.(interface {
		ScopeStatus(Node, ontology.Effective) (string, error)
	}); ok {
		status = provider.ScopeStatus
	}
	if proposal != nil {
		// This in-memory ID joins only these already observed endpoints. It
		// never enters storage, receipts, hooks or the returned decision.
		target := nodes[0]
		for i := 0; ; i++ {
			id = fmt.Sprintf("<new:%d>", i)
			if !seen[id] {
				break
			}
		}
		node, edge, err := proposal.appendTo(p.snapshot, p.binding, target, *selector, id)
		if err != nil {
			return policyPoint{}, err
		}
		nodes = append(nodes, node)
		edges = append(edges, edge)
		if providerStatus := status; providerStatus != nil {
			status = func(n Node, e ontology.Effective) (string, error) {
				if n.ID == id {
					return n.Status, nil
				}
				return providerStatus(n, e)
			}
		}
	}
	point.member = id
	members, _, err := resolveOverlays(ctx, p.snapshot, p.binding, nodes, edges, &b, status, &point, nil)
	if err != nil && !errors.Is(err, ErrNotMember) {
		return policyPoint{}, err
	}
	if pinErr := p.checkPin(); pinErr != nil {
		return policyPoint{}, pinErr
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return policyPoint{}, ctxErr
	}
	if err != nil {
		return policyPoint{}, err
	}
	point.node.SourceOverlay = members[id]
	point.node.Overlay = targetWorkflow(point.node)
	if point.target.ID != "" {
		point.target.SourceOverlay = members[point.target.ID]
		point.target.Overlay = targetWorkflow(point.target)
	}
	point.result.Overlay = members[id]
	point.result.PolicyNodes = slices.Sorted(maps.Keys(seen))
	return point, ctx.Err()
}

func (p *policyPoint) finish(nodes map[string]Node, outgoing map[string]map[string][]Edge, snapshot ontology.Snapshot, document func(string) ontology.Document, b *budget) error {
	p.node = nodes[p.member]
	if p.selector != nil {
		target := nodes[p.selector.ID]
		if target.ID != p.selector.ID || !snapshot.Effective(target.SourceOverlay).ActiveScope(p.selector.Type, target.Type, target.Status) {
			return ErrInvalid
		}
	}
	type relationKey struct{ relation, kind string }
	groups := map[relationKey]map[string][]Edge{}
	for source, rels := range outgoing {
		for name, edges := range rels {
			key := relationKey{name, edges[0].Kind}
			if groups[key] == nil {
				groups[key] = map[string][]Edge{}
			}
			groups[key][source] = edges
		}
	}

	// Partition builds have verified every endpoint and property group.
	// Here the reader supplies all reachable sources, including those owned
	// by other partitions. Check cycles and depth across those boundaries.
	for key, edges := range groups {
		image := Image{}
		nested := func(source string) bool {
			return document(nodes[source].SourceOverlay).ScopeRelations[key.relation].Membership.AllowNestedScopes
		}
		if err := buildRows(key.relation, key.kind, edges, &image, b, nested); err != nil {
			return err
		}
		if p.selector == nil {
			continue
		}
		for _, row := range image.Rows {
			if row.Member != p.member || row.Ancestor != p.selector.ID {
				continue
			}
			target := nodes[row.Ancestor]
			doc := document(p.node.SourceOverlay)
			r := doc.ScopeRelations[row.Relation]
			targetRules := snapshot.Effective(target.SourceOverlay)
			if !slices.Contains(r.TargetScopeTypes, p.selector.Type) || !targetRules.ActiveScope(p.selector.Type, target.Type, target.Status) ||
				!targetRules.AdmitsScopeNode(doc.ScopeTypes[p.selector.Type], target.Type, target.Status) {
				continue
			}
			if p.result.Depth != 0 {
				return fmt.Errorf("%w: ambiguous scope relation", ErrCoverage)
			}
			p.target = target
			p.result.Scope, p.result.Relation, p.result.Depth = *p.selector, row.Relation, row.Depth
		}
	}
	if p.selector != nil {
		if p.result.Depth == 0 {
			if p.usedAlternateTarget {
				// An alternative overlay could interpret reachable edges
				// differently. Only a disconnected selector is a proven miss.
				seen := map[string]bool{p.member: true}
				queue := []string{p.member}
				for i := 0; i < len(queue); i++ {
					for _, group := range outgoing[queue[i]] {
						if err := b.use(len(group)); err != nil {
							return err
						}
						for _, edge := range group {
							if edge.Target == p.selector.ID {
								return ErrCoverage
							}
							if !seen[edge.Target] {
								queue = append(queue, edge.Target)
								seen[edge.Target] = true
							}
						}
					}
				}
			}
			return ErrNotMember
		}
		if p.usedAlternateTarget {
			return fmt.Errorf("%w: member requires its directly selected governing target", ErrCoverage)
		}
		return nil
	}

	// A predicate may choose one specific governing target even when a
	// second target supplies exactly the same workflow. Use the actual edges.
	doc := document(p.node.SourceOverlay)
	for name, edges := range outgoing[p.member] {
		r := doc.ScopeRelations[name]
		predicate := ontology.ScopePredicate{Property: r.Membership.Overlay.Property, Equals: r.Membership.Overlay.Equals}
		for _, e := range edges {
			if r.Membership.Overlay.Mode == ontology.ScopeOverlayFromPredicate && !predicate.Matches(e.Properties) {
				continue
			}
			for _, typ := range r.TargetScopeTypes {
				if doc.ScopeTypes[typ].NodeType != nodes[e.Target].Type {
					continue
				}
				if p.result.Depth != 0 {
					p.result = MemberPolicy{}
					return nil
				}
				p.result.Scope = model.ScopeSelector{Type: typ, ID: e.Target}
				p.result.Relation, p.result.Depth = name, 1
			}
		}
	}
	return nil
}

func (m *proposedMembership) appendTo(snapshot ontology.Snapshot, binding Binding, target Node, selector model.ScopeSelector, id string) (Node, Edge, error) {
	// With exactly one target, every admissible overlay policy must select
	// that target's supplied workflow. The full evaluator still checks all
	// candidate partitions and every empty group before returning a decision.
	e := snapshot.Effective(targetWorkflow(target))
	doc := e.Document()
	for name, r := range doc.ScopeRelations {
		if r.Archived || m.relation != "" && name != m.relation || !slices.Contains(r.SourceTypes, m.sourceType) || !slices.Contains(r.TargetScopeTypes, selector.Type) {
			continue
		}
		if m.decision.Relation != "" {
			return Node{}, Edge{}, ErrInvalid
		}
		m.decision.Relation, m.decision.Kind = name, r.EdgeKind
	}
	status, ok := e.InitialStatus(m.sourceType)
	if !ok || m.decision.Relation == "" {
		return Node{}, Edge{}, ErrInvalid
	}
	indexes, err := e.CheckEdge(m.decision.Kind, m.properties)
	if err != nil {
		return Node{}, Edge{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	m.decision.Indexes = indexes
	return Node{ID: id, Type: m.sourceType, Status: status, Revision: binding.Revision},
		Edge{Source: id, Target: target.ID, Kind: m.decision.Kind, Relation: m.decision.Relation, Properties: m.properties, Revision: binding.Revision}, nil
}

// An unrelated selector cannot select a source's "selected" workflow. Prove
// a valid source graph using an actual direct target before reporting an
// absence. For a scope target whose own workflow depends on a selection,
// all admissible direct choices must agree on its governing workflow.
func directTargetOverlay(n Node, groups map[string][]Edge, nodes map[string]Node, snapshot ontology.Snapshot, document func(string) ontology.Document, b *budget, requireAgreement bool) (string, error) {
	var workflow string
	found := false
	for _, name := range slices.Sorted(maps.Keys(groups)) {
		for _, edge := range groups[name] {
			t := nodes[edge.Target]
			doc := document(snapshot.EffectiveOverlay(targetWorkflow(t)))
			r := doc.ScopeRelations[name]
			if err := b.use(len(r.TargetScopeTypes) + 1); err != nil {
				return "", err
			}
			for _, typ := range r.TargetScopeTypes {
				if doc.ScopeTypes[typ].NodeType != t.Type {
					continue
				}
				scope := model.ScopeSelector{Type: typ, ID: t.ID}
				raw, err := resolveMemberOverlay(n, groups, nodes, snapshot, document, &scope, b)
				if err == nil {
					if !requireAgreement {
						return raw, nil
					}
					if found && raw != workflow {
						return "", ErrCoverage
					}
					found, workflow = true, raw
					continue
				}
				if !errors.Is(err, ErrCoverage) {
					return "", err
				}
			}
		}
	}
	if found {
		return workflow, nil
	}
	return "", ErrCoverage
}

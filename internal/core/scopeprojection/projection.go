// Package scopeprojection decodes the complete final graph observed by a
// protected ontology edit or cutover rehearsal. It performs no storage reads.
package scopeprojection

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/recordimage"
	"github.com/buildbetter-app/plugs/internal/core/scopeclosure"
	"github.com/buildbetter-app/plugs/internal/core/scopecoverage"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/plugins/workflow"
)

type Graph struct {
	Nodes      []scopeclosure.Node
	Edges      []scopeclosure.Edge
	Sources    []driver.EdgePropertySource
	ReadyNodes []scopecoverage.ReadyNode
}

type projection struct {
	graph     Graph
	snapshot  ontology.Snapshot
	nodes     map[string]scopeclosure.Node
	projects  map[string]string
	documents map[string]ontology.Document
}

// Collect defaults a scope's own workflow binding to its immutable ID.
func Collect(snapshot ontology.Snapshot, records []driver.Record, provider workflow.ScopeCheckpointInventory, sourceByID map[string]string) (Graph, error) {
	return CollectWithBindings(snapshot, records, provider, sourceByID, nil)
}

// CollectWithBindings separates the declarations governing a member's outgoing
// edges from the workflow that member offers to others when it is a scope.
// A nil source map denotes the pre-cutover view governed by stored projects.
// Provider inventory is the authenticated output of ScanScopeCheckpoint.
func CollectWithBindings(snapshot ontology.Snapshot, records []driver.Record, provider workflow.ScopeCheckpointInventory, sourceByID, targetByID map[string]string) (Graph, error) {
	if snapshot.Digest() == "" {
		return Graph{}, fmt.Errorf("missing compiled ontology")
	}
	p := projection{snapshot: snapshot, nodes: map[string]scopeclosure.Node{}, projects: map[string]string{}, documents: map[string]ontology.Document{}}
	anchors := make(map[string]bool, len(records))
	beads := make(map[string]recordimage.Document)
	for _, row := range records {
		id := row.Ref.ID
		if row.Ref.Validate() != nil || !row.Ref.IsID() || !row.Ref.Branch.IsZero() || !named(id) || row.Revision.Validate() != nil || row.Revision.IsZero() || row.Revision.String() != string(row.Revision) || anchors[id] {
			return Graph{}, fmt.Errorf("invalid or repeated physical graph record %q", id)
		}
		anchors[id] = true
		switch row.Kind {
		case "edge":
			continue
		case "bead":
		default:
			return Graph{}, fmt.Errorf("unsupported graph record %q", row.Kind)
		}
		value, err := decodeNode(row)
		if err != nil {
			return Graph{}, fmt.Errorf("node %q: %w", id, err)
		}
		project := value.document.Project
		if bound, ok := sourceByID[id]; ok {
			if project != "" && project != bound {
				return Graph{}, fmt.Errorf("node %q project differs from its pinned member context", id)
			}
			project = bound
		}
		n := scopeclosure.Node{ID: id, Type: value.document.Type, Status: value.status, Archived: value.archived, Overlay: targetByID[id], Revision: row.Revision}
		if err := p.addNode(n, project); err != nil {
			return Graph{}, err
		}
		// A row-local order can be certified without any lease clock,
		// workflow blocker or hierarchy fact at read time.
		p.graph.ReadyNodes = append(p.graph.ReadyNodes, readyNode(snapshot.Effective(project), row, value.document))
		// Only outgoing graph facts are needed by the second pass.
		beads[id] = recordimage.Document{Parent: value.document.Parent, Links: value.document.Links}
	}

	if len(provider.Items) != 0 || len(provider.Relations) != 0 {
		head, ns := provider.Head, provider.Namespace
		if head.StoreID == "" || head.Incarnation == "" || head.Head.Validate() != nil || head.Head.IsZero() || head.Head.String() != string(head.Head) || ns.Expected == 0 ||
			ns.StoreID != head.StoreID || ns.Incarnation != head.Incarnation || ns.Key != driver.SourcePlaneWorkflowNamespaceV1 {
			return Graph{}, fmt.Errorf("unbound workflow graph")
		}
	}
	for _, item := range provider.Items {
		if anchors[item.ID] {
			return Graph{}, fmt.Errorf("workflow node %q collides with a physical record", item.ID)
		}
		project := item.Project
		if sourceByID != nil {
			// Retained checkpoint partitions still route physical source keys.
			// Their previous project cannot supply membership after cutover.
			project = sourceByID[item.ID]
		}
		status, ok := ProviderStatus(snapshot.Effective(project), item.Type, item.Status)
		if !ok {
			return Graph{}, fmt.Errorf("workflow node %q has no declared status for %q", item.ID, item.Status)
		}
		n := scopeclosure.Node{ID: item.ID, Type: item.Type, Status: status, Overlay: targetByID[item.ID], Revision: provider.Head.Head}
		if err := p.addNode(n, project); err != nil {
			return Graph{}, err
		}
	}
	for _, bindings := range []map[string]string{sourceByID, targetByID} {
		for id, name := range bindings {
			if _, present := p.nodes[id]; !present || name != "" && !named(name) {
				return Graph{}, fmt.Errorf("invalid pinned overlay binding for %q", id)
			}
		}
	}

	rels := make(map[[3]string]bool)
	for _, row := range records {
		src := driver.EdgePropertySource{Anchor: row.Ref, BodyDigest: driver.EdgePropertyBodyDigest(row.Body)}
		if row.Kind == "bead" {
			id := row.Ref.ID
			n := p.nodes[id]
			src.Source, src.Project = row.Ref, p.projects[id]
			src.Endpoint = &driver.EdgePropertyEndpoint{Type: n.Type, Status: n.Status, Archived: n.Archived}
			if err := p.embedded(&src, beads[id], n); err != nil {
				return Graph{}, err
			}
		} else {
			edge, err := recordimage.DecodeEdge(row.Body)
			if err != nil {
				return Graph{}, fmt.Errorf("edge %q: %w", row.Ref.ID, err)
			}
			if model.Natural64(edge.Revision) != row.Revision {
				return Graph{}, fmt.Errorf("edge %q revision differs from storage", row.Ref.ID)
			}
			key := [3]string{edge.Relation, edge.Source.ID, edge.Target.ID}
			if rels[key] {
				return Graph{}, fmt.Errorf("duplicate %q membership from %q to %q", edge.Relation, edge.Source.ID, edge.Target.ID)
			}
			rels[key] = true
			if err := p.standalone(&src, edge, row.Revision); err != nil {
				return Graph{}, err
			}
		}
		p.graph.Sources = append(p.graph.Sources, src)
	}
	// One authenticated provider can own edges that originate at ordinary
	// nodes. Its physical namespace stays attached to each such source.
	bySource := map[string]*driver.EdgePropertySource{}
	providerSource := func(id string) *driver.EdgePropertySource {
		src := bySource[id]
		if src == nil {
			ref := model.Ref{ID: id}
			src = &driver.EdgePropertySource{Anchor: ref, Source: ref, Namespace: provider.Namespace.Key, Project: p.projects[id]}
			bySource[id] = src
		}
		return src
	}
	for _, item := range provider.Items {
		providerSource(item.ID)
	}
	mixed := map[[3]string]bool{}
	for _, src := range p.graph.Sources {
		for _, link := range src.Links {
			if _, ordinaryTarget := beads[link.To.ID]; src.Relation == "" && !ordinaryTarget {
				mixed[[3]string{src.Source.ID, link.Kind, link.To.ID}] = true
			}
		}
	}
	for _, edge := range provider.Relations {
		_, durableSource := beads[edge.From]
		_, durableTarget := beads[edge.To.ID]
		if durableSource && durableTarget {
			return Graph{}, fmt.Errorf("workflow relation lacks a provider endpoint")
		}
		if mixed[[3]string{edge.From, edge.Kind, edge.To.ID}] {
			return Graph{}, fmt.Errorf("relation has both an ordinary and provider owner")
		}
		src := providerSource(edge.From)
		if err := p.ordinary(src, edge.Kind, edge.To, edge.Properties, provider.Head.Head, false, false); err != nil {
			return Graph{}, err
		}
	}
	for _, src := range bySource {
		p.graph.Sources = append(p.graph.Sources, *src)
	}
	p.sort()
	return p.graph, nil
}

func (p *projection) embedded(src *driver.EdgePropertySource, doc recordimage.Document, node scopeclosure.Node) error {
	hasParent := false
	for _, link := range doc.Links {
		external := link.TargetKind == model.LinkTargetExternal
		if !external && doc.Parent != nil && link.Kind == "parent-child" && link.To.ID == doc.Parent.ID {
			hasParent = true
		}
		if err := p.ordinary(src, link.Kind, link.To, link.Properties, node.Revision, node.Archived, external); err != nil {
			return err
		}
	}
	if doc.Parent != nil && !hasParent {
		return p.ordinary(src, "parent-child", *doc.Parent, nil, node.Revision, node.Archived, false)
	}
	return nil
}

func (p *projection) ordinary(src *driver.EdgePropertySource, kind string, to model.Ref, props model.LinkProperties, rev model.Revision, archived, external bool) error {
	if err := model.ValidateStoredLinkIdentity(kind, to); err != nil {
		return err
	}
	if err := model.ValidateLinkProperties(props); err != nil {
		return err
	}
	indexes, err := p.snapshot.Effective(src.Project).CheckEdge(kind, props)
	if err != nil {
		return err
	}
	if external {
		return nil // External identity never resolves against local graph IDs.
	}
	source, srcOK := p.nodes[src.Source.ID]
	target, tgtOK := p.nodes[to.ID]
	if !srcOK || !archived && (!tgtOK || source.Archived || target.Archived) {
		return fmt.Errorf("unavailable endpoint of link %q from %q to %q", kind, src.Source.ID, to.ID)
	}
	p.graph.Edges = append(p.graph.Edges, scopeclosure.Edge{Source: source.ID, Target: to.ID, Kind: kind, Properties: props.Clone(), Archived: archived, Revision: rev})
	if !archived {
		src.Links = append(src.Links, driver.SourceLink{Kind: kind, To: to, Properties: props.Clone(), Indexes: indexes})
	}
	return nil
}

func (p *projection) standalone(src *driver.EdgePropertySource, e recordimage.Edge, rev model.Revision) error {
	source, srcOK := p.nodes[e.Source.ID]
	target, tgtOK := p.nodes[e.Target.ID]
	if srcOK && source.Type != e.Source.Type || tgtOK && target.Type != e.Target.Type {
		return fmt.Errorf("typed endpoints differ from records for edge %q", src.Anchor.ID)
	}
	src.Source, src.Project, src.Relation = model.Ref{ID: e.Source.ID}, p.projects[e.Source.ID], e.Relation
	p.graph.Edges = append(p.graph.Edges, scopeclosure.Edge{Source: e.Source.ID, Target: e.Target.ID, Kind: e.Kind, Relation: e.Relation, Properties: e.Properties.Clone(), Archived: e.Archived, Revision: rev})
	if e.Archived {
		// The digest still anchors this exact retired image. It contributes no
		// current membership or property-index fact for a historical endpoint.
		return nil
	}
	if !srcOK || !tgtOK || source.Archived || target.Archived {
		return fmt.Errorf("unavailable endpoint of active edge %q", src.Anchor.ID)
	}
	effective := p.snapshot.Effective(source.SourceOverlay)
	decl := p.documents[source.SourceOverlay]
	r, ok := decl.ScopeRelations[e.Relation]
	if !ok || r.Archived || r.EdgeKind != e.Kind || !slices.Contains(r.SourceTypes, source.Type) {
		return fmt.Errorf("edge %q does not match its source relation declaration", src.Anchor.ID)
	}
	targetRules := p.snapshot.Effective(target.SourceOverlay)
	active := false
	for _, name := range r.TargetScopeTypes {
		if targetRules.ActiveScope(name, target.Type, target.Status) && targetRules.AdmitsScopeNode(decl.ScopeTypes[name], target.Type, target.Status) {
			active = true
			break
		}
	}
	if !active {
		return fmt.Errorf("edge %q targets an inactive scope", src.Anchor.ID)
	}
	indexes, err := effective.CheckEdge(e.Kind, e.Properties)
	if err != nil {
		return err
	}
	src.Links = []driver.SourceLink{{Kind: e.Kind, Relation: e.Relation, Active: true, To: model.Ref{ID: e.Target.ID}, Properties: e.Properties.Clone(), Indexes: indexes}}
	return nil
}

func (p *projection) sort() {
	slices.SortFunc(p.graph.ReadyNodes, func(a, b scopecoverage.ReadyNode) int { return cmp.Compare(a.ID, b.ID) })
	slices.SortFunc(p.graph.Nodes, func(a, b scopeclosure.Node) int { return cmp.Compare(a.ID, b.ID) })
	slices.SortFunc(p.graph.Edges, func(a, b scopeclosure.Edge) int {
		if c := cmp.Or(cmp.Compare(a.Source, b.Source), cmp.Compare(a.Relation, b.Relation), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Target, b.Target), cmp.Compare(a.Revision, b.Revision)); c != 0 {
			return c
		}
		return compareProperties(a.Properties, b.Properties)
	})
	for i := range p.graph.Sources {
		slices.SortFunc(p.graph.Sources[i].Links, func(a, b driver.SourceLink) int {
			if c := cmp.Or(cmp.Compare(a.Relation, b.Relation), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.To.ID, b.To.ID)); c != 0 {
				return c
			}
			return compareProperties(a.Properties, b.Properties)
		})
	}
	slices.SortFunc(p.graph.Sources, func(a, b driver.EdgePropertySource) int {
		return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Anchor.ID, b.Anchor.ID))
	})
}

// Wire JSON for each admitted property is already canonical; encoding the
// map orders its keys. Most links have distinct endpoints and skip this tie.
func compareProperties(a, b model.LinkProperties) int {
	if len(a) == 0 && len(b) == 0 {
		return 0
	}
	left, _ := json.Marshal(a)
	right, _ := json.Marshal(b)
	return bytes.Compare(left, right)
}

func readyNode(e ontology.Effective, row driver.Record, doc recordimage.Document) scopecoverage.ReadyNode {
	n := scopecoverage.ReadyNode{ID: doc.ID, Type: doc.Type}
	if e.LegacyContract() || doc.CheckNodeRevision(row.Revision) != nil || len(e.CheckStoredFields(doc.Type, doc.Fields, row.Revision)) != 0 {
		n.Dynamic = true
		return n
	}
	status, _ := doc.Fields["status"].(string)
	if !e.ReadyEligible(doc.Type, status) || !e.ReadyFieldsPass(ontology.BeadState{Type: doc.Type, Status: status, Fields: readyFields(doc.Fields)}) || doc.Fields["blocked"] == true {
		return n
	}
	created, known := doc.CreationTime()
	if !known || strings.Contains(doc.ID, "/") || doc.Lease != nil || doc.Parent != nil || len(doc.Links) != 0 || len(doc.Metadata) != 0 {
		n.Dynamic = true
		return n
	}
	order, problems := e.ReadyTuple(doc.Type, doc.ID, doc.Fields, created)
	n.Order, n.Dynamic = order, len(problems) != 0
	return n
}

// The status is a core Ready input, not an authored field evaluated by guards.
func readyFields(fields map[string]any) map[string]any {
	ready := maps.Clone(fields)
	delete(ready, "status")
	return ready
}

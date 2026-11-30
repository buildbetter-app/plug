package scopeclosure

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
)

func declaration(t *testing.T, nested bool, mode string) ontology.Snapshot {
	t.Helper()
	d := ontology.DefaultDocument()
	d.Types["circle"] = ontology.Type{Name: "Circle", Workflow: "issue"}
	d.ScopeTypes = map[string]ontology.ScopeType{"team": {NodeType: "circle", Active: ontology.ScopeActivity{StatusCategories: []ontology.Category{ontology.Unstarted}}}}
	d.EdgeKinds = map[string]ontology.EdgeKind{"affiliation": {Properties: map[string]ontology.Field{"level": {Type: "integer", Required: true}}}}
	r := ontology.ScopeRelation{EdgeKind: "affiliation", Directed: true, SourceTypes: []string{"issue"}, TargetScopeTypes: []string{"team"}, Membership: ontology.ScopeMembership{AllowNestedScopes: nested, Overlay: ontology.ScopeOverlay{Mode: mode}}}
	if nested {
		r.SourceTypes = append(r.SourceTypes, "circle")
	}
	if mode == ontology.ScopeOverlayFromPredicate {
		one := 1
		r.Membership.Predicates = []ontology.ScopePredicate{{Property: "level", Equals: 2, Min: 1, Max: &one}}
		r.Membership.Overlay.Property = "level"
		r.Membership.Overlay.Equals = 2
	}
	d.ScopeRelations = map[string]ontology.ScopeRelation{"assigned": r}
	s, p := ontology.Compile(d, nil, nil)
	if len(p) != 0 {
		t.Fatal(p)
	}
	return s
}
func fixtureNode(id, typ string) Node { return Node{ID: id, Type: typ, Status: "todo", Revision: "4"} }
func fixtureEdge(src, dst, level string) Edge {
	return Edge{Source: src, Target: dst, Kind: "affiliation", Relation: "assigned", Properties: model.LinkProperties{"level": json.RawMessage(level)}, Revision: "5"}
}
func fixtureBinding() Binding {
	return Binding{StoreID: "s", Incarnation: "i", Revision: "7", OntologyRevision: "3", WorkflowGeneration: 2}
}

func TestScopeClosureDirectCardinalityAndTypedOverlay(t *testing.T) {
	s := declaration(t, false, ontology.ScopeOverlayFromPredicate)
	nodes := []Node{fixtureNode("task", "issue"), fixtureNode("east", "circle"), fixtureNode("west", "circle")}
	edges := []Edge{fixtureEdge("task", "west", "2"), fixtureEdge("task", "east", "1")}
	unrelated := fixtureEdge("task", "missing", "2")
	unrelated.Relation = ""
	good := append(slices.Clone(edges), unrelated)
	i, err := Build(s, fixtureBinding(), nodes, good, DefaultLimits())
	if err != nil || len(i.Rows) != 2 || i.Rows[0].Ancestor != "east" || i.Rows[1].Ancestor != "west" || !reflect.DeepEqual(i.Overlays, []OverlayRow{{Relation: "assigned", Member: "task", Overlay: "west"}}) {
		t.Fatalf("direct image %+v, error %v", i, err)
	}
	for _, tc := range []struct {
		name string
		edit func([]Node, []Edge) ([]Node, []Edge)
	}{
		{"no membership", func(n []Node, e []Edge) ([]Node, []Edge) { return n, nil }},
		{"duplicate equality matches", func(n []Node, e []Edge) ([]Node, []Edge) { e[1] = fixtureEdge("task", "east", "2"); return n, e }},
		{"archived sole match", func(n []Node, e []Edge) ([]Node, []Edge) { e[0].Archived = true; return n, e }},
		{"wrong type", func(n []Node, e []Edge) ([]Node, []Edge) { e[1] = fixtureEdge("task", "east", `"1"`); return n, e }},
		{"inactive scope", func(n []Node, e []Edge) ([]Node, []Edge) { n[1].Status = "done"; return n, e }},
		{"archived scope", func(n []Node, e []Edge) ([]Node, []Edge) { n[2].Archived = true; return n, e }},
		{"ambiguous endpoint", func(n []Node, e []Edge) ([]Node, []Edge) { return n, append(e, e[0]) }},
		{"uncovered edge revision", func(n []Node, e []Edge) ([]Node, []Edge) { e[0].Revision = "8"; return n, e }},
		{"wrong relation kind", func(n []Node, e []Edge) ([]Node, []Edge) { e[0].Kind = "something"; return n, e }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, e := tc.edit(slices.Clone(nodes), slices.Clone(edges))
			image, err := Build(s, fixtureBinding(), n, e, DefaultLimits())
			if !errors.Is(err, ErrInvalid) || image.SourceDigest != "" {
				t.Fatalf("admitted invalid graph: %+v %v", image, err)
			}
		})
	}
}

func TestScopeClosureNestedDiamondBoundsAndHistoricalCommitment(t *testing.T) {
	s := declaration(t, true, ontology.ScopeOverlaySelected)
	nodes := []Node{fixtureNode("task", "issue"), fixtureNode("middle", "circle"), fixtureNode("root", "circle")}
	edges := []Edge{fixtureEdge("task", "middle", "1"), fixtureEdge("middle", "root", "1"), fixtureEdge("task", "root", "1")}
	binding := fixtureBinding()
	image, err := Build(s, binding, nodes, edges, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if len(image.Rows) != 3 || image.Rows[2] != (Row{Kind: "affiliation", Relation: "assigned", Ancestor: "root", Member: "task", Depth: 1}) {
		t.Fatalf("closure rows %+v", image.Rows)
	}
	digest, err := image.Digest()
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(nodes)
	slices.Reverse(edges)
	shuffled, err := Build(s, binding, nodes, edges, DefaultLimits())
	if err != nil || !reflect.DeepEqual(shuffled, image) {
		t.Fatalf("reordered input changed image: %+v, %v", shuffled, err)
	}
	raw, _ := json.Marshal(image)
	var reopened Image
	if err := json.Unmarshal(raw, &reopened); err != nil {
		t.Fatal(err)
	}
	if err := reopened.Verify(binding, s.Digest(), digest); err != nil {
		t.Fatal(err)
	}
	for _, edit := range []func(*Binding){
		func(b *Binding) { b.StoreID = "other" }, func(b *Binding) { b.Incarnation = "other" },
		func(b *Binding) { b.Revision = "8" }, func(b *Binding) { b.OntologyRevision = "4" },
		func(b *Binding) { b.Overlay = "south" }, func(b *Binding) { b.WorkflowGeneration++ },
	} {
		b := binding
		edit(&b)
		if !errors.Is(image.Verify(b, s.Digest(), digest), ErrCoverage) {
			t.Fatal("accepted stale binding", b)
		}
	}
	reopened.Rows[0].Depth++
	if !errors.Is(reopened.Verify(binding, s.Digest(), digest), ErrCoverage) {
		t.Fatal("accepted corrupted rows")
	}
	changed := slices.Clone(edges)
	changed[0] = fixtureEdge(changed[0].Source, changed[0].Target, "2")
	different, err := Build(s, binding, nodes, changed, DefaultLimits())
	if err != nil || image.SourceDigest == different.SourceDigest || !errors.Is(different.Verify(binding, s.Digest(), digest), ErrCoverage) {
		t.Fatal("property-only change reused historical proof", err)
	}
	for _, limits := range []Limits{{1, 100, 100}, {5, 1, 100}, {5, 100, 2}} {
		partial, err := Build(s, binding, nodes, edges, limits)
		if !errors.Is(err, ErrBudget) || partial.SourceDigest != "" {
			t.Fatalf("limits %+v: %+v %v", limits, partial, err)
		}
	}
	partial, err := Build(s, binding, nodes, append(edges, fixtureEdge("root", "middle", "1")), DefaultLimits())
	if !errors.Is(err, ErrCycle) || partial.SourceDigest != "" {
		t.Fatalf("cycle: %+v %v", partial, err)
	}
}

func TestScopeClosureTransitiveDepthAndEqualScopeOverlays(t *testing.T) {
	s := declaration(t, true, ontology.ScopeOverlayAllAgree)
	n := []Node{fixtureNode("a", "circle"), fixtureNode("b", "circle"), fixtureNode("c", "circle"), fixtureNode("d", "issue")}
	n[0].Overlay = "shared"
	n[1].Overlay = "shared"
	e := []Edge{fixtureEdge("b", "a", "1"), fixtureEdge("c", "b", "1"), fixtureEdge("c", "a", "1"), fixtureEdge("d", "c", "1")}
	image, err := Build(s, fixtureBinding(), n, e, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(image.Rows, Row{Kind: "affiliation", Relation: "assigned", Ancestor: "a", Member: "d", Depth: 2}) {
		t.Fatalf("missing transitive member: %+v", image.Rows)
	}
	n[1].Overlay = "other"
	if _, err := Build(s, fixtureBinding(), n, e, DefaultLimits()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("disagreeing overlays: %v", err)
	}
}

func TestScopeClosureEmptyImageHasOneCommitment(t *testing.T) {
	s := declaration(t, false, ontology.ScopeOverlaySelected)
	empty, err := Build(s, fixtureBinding(), nil, nil, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	image, err := Build(s, fixtureBinding(), []Node{}, []Edge{}, DefaultLimits())
	if err != nil || !reflect.DeepEqual(empty, image) {
		t.Fatalf("empty sources acquired different commitments: %+v %+v %v", empty, image, err)
	}
}

func TestScopeClosureValidatesOnlyOwnedSourcesAcrossOverlays(t *testing.T) {
	base := declaration(t, false, ontology.ScopeOverlayFromPredicate).Effective("").Document()
	s, p := ontology.Compile(base, map[string]ontology.Document{"east": {}}, nil)
	if len(p) != 0 {
		t.Fatal(p)
	}
	nodes := []Node{fixtureNode("a", "issue"), fixtureNode("b", "issue"), fixtureNode("team", "circle")}
	nodes[0].SourceOverlay = "unconfigured"
	nodes[1].SourceOverlay = "east"
	nodes[2].SourceOverlay = "east"
	edges := []Edge{fixtureEdge("a", "team", "2"), fixtureEdge("b", "team", "2")}
	baseBinding := fixtureBinding()
	east := baseBinding
	east.Overlay = "east"
	for _, tc := range []struct {
		binding Binding
		edge    Edge
	}{{baseBinding, edges[0]}, {east, edges[1]}} {
		image, err := Build(s, tc.binding, nodes, []Edge{tc.edge}, DefaultLimits())
		if err != nil || len(image.Rows) != 1 || image.Rows[0].Member != tc.edge.Source {
			t.Fatalf("owned partition %q: %+v %v", tc.binding.Overlay, image, err)
		}
		if _, err := Build(s, tc.binding, nodes, edges, DefaultLimits()); !errors.Is(err, ErrInvalid) {
			t.Fatal("admitted edges of another source partition", err)
		}
	}
	nested := declaration(t, true, ontology.ScopeOverlaySelected).Effective("").Document()
	s, p = ontology.Compile(nested, map[string]ontology.Document{"east": {}}, nil)
	if len(p) != 0 {
		t.Fatal(p)
	}
	if _, err := Build(s, baseBinding, nodes, edges[:1], DefaultLimits()); !errors.Is(err, ErrCoverage) {
		t.Fatal("certified partial transitive membership across partitions", err)
	}
}

func TestResolveOverlayOnlyRulesAndIndependentTargetBindings(t *testing.T) {
	base := declaration(t, false, ontology.ScopeOverlayFromPredicate).Effective("").Document()
	assign := base.ScopeRelations["assigned"]
	base.ScopeRelations = nil
	base.Types["region"] = ontology.Type{Name: "Region", Workflow: "issue"}
	base.ScopeTypes["region"] = ontology.ScopeType{NodeType: "region", Active: ontology.ScopeActivity{StatusCategories: []ontology.Category{ontology.Unstarted}}}
	own := ontology.ScopeRelation{EdgeKind: "affiliation", Directed: true, SourceTypes: []string{"circle"}, TargetScopeTypes: []string{"region"}, Membership: ontology.ScopeMembership{AllowNestedScopes: true, Overlay: ontology.ScopeOverlay{Mode: ontology.ScopeOverlayAllAgree}}}
	one := 1
	north := ontology.Document{ScopeRelations: map[string]ontology.ScopeRelation{"nested": own}}
	west := assign
	west.Membership = ontology.ScopeMembership{Active: ontology.ScopeCardinality{Max: &one}, Predicates: []ontology.ScopePredicate{{Property: "level", Equals: 1, Min: 1, Max: &one}}, Overlay: ontology.ScopeOverlay{Mode: ontology.ScopeOverlayFromPredicate, Property: "level", Equals: 1}}
	compile := func(w ontology.ScopeRelation, n ontology.Document) ontology.Snapshot {
		t.Helper()
		s, problems := ontology.Compile(base, map[string]ontology.Document{"East": {ScopeRelations: map[string]ontology.ScopeRelation{"assigned": assign}}, "West": {ScopeRelations: map[string]ontology.ScopeRelation{"assigned": w}}, "North": n}, nil)
		if len(problems) != 0 {
			t.Fatal(problems)
		}
		return s
	}
	nodes := []Node{fixtureNode("task", "issue"), fixtureNode("group-1", "circle"), fixtureNode("group-2", "circle"), fixtureNode("root", "region")}
	nodes[1].Overlay, nodes[2].Overlay, nodes[3].Overlay = "East", "West", "North"
	parent := fixtureEdge("group-1", "root", "1")
	parent.Relation = "nested"
	edges := []Edge{parent, fixtureEdge("task", "group-1", "2"), fixtureEdge("task", "group-2", "1")}
	s := compile(west, north)
	resolve := func(s ontology.Snapshot) (map[string]string, map[string]string, error) {
		return ResolveOverlays(context.Background(), s, fixtureBinding(), nodes, edges, DefaultLimits())
	}
	got, targets, err := resolve(s)
	if err != nil || got["task"] != "East" || got["group-1"] != "North" || targets["group-1"] != "East" || len(got) != len(nodes) || len(targets) != 3 {
		t.Fatalf("member bindings %v and target bindings %v: %v", got, targets, err)
	}
	// Changing the member's own declaration makes its status inactive as a
	// target. Its sealed target workflow and all of its stored edges agree.
	north.ScopeTypes = map[string]ontology.ScopeType{"team": {NodeType: "circle", Active: ontology.ScopeActivity{StatusCategories: []ontology.Category{ontology.Completed}}}}
	if _, _, err := resolve(compile(west, north)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("inactive nested target: %v", err)
	}
	north.ScopeTypes = nil
	west.Membership.Active.Max = nil
	if _, _, err := resolve(compile(west, north)); !errors.Is(err, ErrCoverage) {
		t.Fatalf("two self-consistent overlays: %v", err)
	}
	west.Membership.Overlay = ontology.ScopeOverlay{Mode: ontology.ScopeOverlaySelected}
	if _, _, err := resolve(compile(west, north)); !errors.Is(err, ErrCoverage) {
		t.Fatalf("explicit selection required: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := ResolveOverlays(ctx, s, fixtureBinding(), nodes, edges, DefaultLimits()); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
	limits := DefaultLimits()
	limits.MaxWork = len(nodes) + len(edges)
	if _, _, err := ResolveOverlays(context.Background(), s, fixtureBinding(), nodes, edges, limits); !errors.Is(err, ErrBudget) {
		t.Fatalf("work limit: %v", err)
	}
}
func TestStoredClosureBytesBindRowsAndHeader(t *testing.T) {
	s := declaration(t, true, ontology.ScopeOverlayAllAgree)
	binding := fixtureBinding()
	i := Image{Binding: binding, OntologyDigest: s.Digest(), Rows: []Row{{Kind: "edge", Relation: "r", Ancestor: "scope", Member: "x<&", Depth: 1}}, Overlays: []OverlayRow{}}
	raw, err := json.Marshal(i)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := i.Digest()
	if err != nil {
		t.Fatal(err)
	}
	for _, full := range []bool{true, false} {
		got, err := ReadStored(raw, binding, s.Digest(), digest, full)
		if err != nil || got.Binding != binding || full && !reflect.DeepEqual(got, i) || !full && got.Rows != nil {
			t.Fatalf("read full=%t: %+v %v", full, got, err)
		}
		different := binding
		different.WorkflowGeneration++
		if _, err := ReadStored(raw, different, s.Digest(), digest, full); !errors.Is(err, ErrCoverage) {
			t.Fatal("accepted wrong generation")
		}
		if _, err := ReadStored(append(slices.Clone(raw), ' '), binding, s.Digest(), digest, full); !errors.Is(err, ErrCoverage) {
			t.Fatal("accepted altered bytes")
		}
	}
}

func TestStoredClosureBoundsSelectedAncestor(t *testing.T) {
	image := Image{Binding: fixtureBinding(), OntologyDigest: strings.Repeat("a", 64), Rows: []Row{
		{Relation: "member", Ancestor: "first", Member: "outside", Depth: 2},
		{Relation: "member", Ancestor: "selected", Member: "included", Depth: 1},
		{Relation: "member", Ancestor: "tail", Member: "outside", Depth: 2},
	}}
	raw, err := json.Marshal(image)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := image.Digest()
	if err != nil {
		t.Fatal(err)
	}
	selected, err := ReadStoredBounded(raw, image.Binding, image.OntologyDigest, digest, "member", "selected", Limits{MaxRows: 1, MaxDepth: 1, MaxWork: 3})
	if err != nil || len(selected.Rows) != 1 || selected.Rows[0].Member != "included" {
		t.Fatalf("selected closure rows: %+v %v", selected.Rows, err)
	}
	if _, err := ReadStoredBounded(raw, image.Binding, image.OntologyDigest, digest, "member", "selected", Limits{MaxRows: 1, MaxDepth: 1, MaxWork: 1}); !errors.Is(err, ErrBudget) {
		t.Fatalf("closure seek ignored the work budget: %v", err)
	}
}

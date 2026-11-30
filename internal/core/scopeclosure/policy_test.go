package scopeclosure

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
)

type policyFixture struct {
	binding Binding
	digest  string
	nodes   map[string]Node
	edges   map[string][]Edge
	read    func(string)
}

func (f *policyFixture) ScopeBinding() (Binding, string) { return f.binding, f.digest }
func (f *policyFixture) ScopeNode(_ context.Context, id string) (Node, error) {
	if f.read != nil {
		f.read(id)
	}
	if n, ok := f.nodes[id]; ok {
		return n, nil
	}
	return Node{}, ErrInvalid
}
func (f *policyFixture) ScopeEdges(_ context.Context, id string, limit int) ([]Edge, error) {
	if len(f.edges[id]) > limit {
		return nil, ErrBudget
	}
	return f.edges[id], nil
}
func (f *policyFixture) ScopeStatus(n Node, _ ontology.Effective) (string, error) {
	if n.Status == "provider-open" {
		return "todo", nil
	}
	return n.Status, nil
}

func compilePolicy(t *testing.T, doc ontology.Document, overlays map[string]ontology.Document) ontology.Snapshot {
	t.Helper()
	w := doc.Workflows["issue"]
	w.Transitions = nil
	doc.Workflows["issue"] = w
	marker := fixtureBinding().OntologyRevision
	s, issues := (ontology.Source{Base: doc, Overlays: overlays, MigrationRevision: &marker}).Candidate(marker)
	if len(issues) != 0 {
		t.Fatal(issues)
	}
	return s
}
func pointFixture(t *testing.T, s ontology.Snapshot, nodes []Node, edges []Edge) (*Policy, *policyFixture) {
	t.Helper()
	f := &policyFixture{binding: fixtureBinding(), digest: s.Digest(), nodes: map[string]Node{}, edges: map[string][]Edge{}}
	for _, n := range nodes {
		f.nodes[n.ID] = n
	}
	for _, e := range edges {
		f.edges[e.Source] = append(f.edges[e.Source], e)
	}
	p, err := NewPolicy(s, f.binding, f, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return p, f
}

func TestPointPolicySelectsDirectScopeByIDAndDeclaredType(t *testing.T) {
	doc := declaration(t, false, ontology.ScopeOverlaySelected).Effective("").Document()
	s := compilePolicy(t, doc, map[string]ontology.Document{"West": {}, "East": {}})
	nodes := []Node{fixtureNode("task", "issue"), fixtureNode("a", "circle"), fixtureNode("b", "circle"), fixtureNode("other", "circle")}
	nodes[0].SourceOverlay = "East"
	nodes[1].Overlay, nodes[2].Overlay, nodes[3].Overlay = "West", "East", "West"
	nodes[1].Status = "provider-open"
	ordinary := fixtureEdge("task", "other", "1")
	ordinary.Relation = ""
	edges := []Edge{fixtureEdge("task", "a", "1"), fixtureEdge("task", "b", "1"), ordinary}
	p, f := pointFixture(t, s, nodes, edges)
	for _, tc := range []struct{ id, want string }{{"a", "West"}, {"b", "East"}} {
		scope := model.ScopeSelector{Type: "team", ID: tc.id}
		got, err := p.Member(t.Context(), "task", &scope)
		if err != nil || !reflect.DeepEqual(got, MemberPolicy{Overlay: tc.want, Scope: scope, Relation: "assigned", Depth: 1, PolicyNodes: []string{"a", "b", "task"}}) {
			t.Fatalf("member %q: %+v, %v", tc.id, got, err)
		}
	}
	for _, scope := range []*model.ScopeSelector{nil, {Type: "circle", ID: "a"}, {Type: "team", ID: "other"}, {Type: "team", ID: "missing"}} {
		if got, err := p.Member(t.Context(), "task", scope); err == nil || !reflect.DeepEqual(got, MemberPolicy{}) {
			t.Fatalf("accepted %+v: %+v, %v", scope, got, err)
		}
	}
	if n, err := p.Target(t.Context(), model.ScopeSelector{Type: "team", ID: "a"}); err != nil || n.Overlay != "West" || n.SourceOverlay != "" || n.Status != "todo" {
		t.Fatalf("target %+v, %v", n, err)
	}
	f.edges["task"][0].Archived = true
	scope := model.ScopeSelector{Type: "team", ID: "a"}
	if got, err := p.Member(t.Context(), "task", &scope); err == nil || !reflect.DeepEqual(got, MemberPolicy{}) {
		t.Fatalf("archived membership: %+v, %v", got, err)
	}
	n := f.nodes["a"]
	n.Status = "done"
	f.nodes["a"] = n
	if _, err := p.Target(t.Context(), scope); !errors.Is(err, ErrInvalid) {
		t.Fatalf("inactive target: %v", err)
	}
}

func TestPointPolicyPreservesGoverningGrantIdentity(t *testing.T) {
	nodes := []Node{fixtureNode("task", "issue"), fixtureNode("a", "circle"), fixtureNode("b", "circle")}
	nodes[1].Overlay, nodes[2].Overlay = "shared", "shared"
	edges := []Edge{fixtureEdge("task", "a", "1"), fixtureEdge("task", "b", "2")}
	scope := model.ScopeSelector{Type: "team", ID: "a"}
	for _, mode := range []string{ontology.ScopeOverlayAllAgree, ontology.ScopeOverlayFromPredicate} {
		t.Run(mode, func(t *testing.T) {
			doc := declaration(t, false, mode).Effective("").Document()
			p, f := pointFixture(t, compilePolicy(t, doc, nil), nodes, edges)
			got, err := p.Member(t.Context(), "task", nil)
			want := MemberPolicy{Overlay: "shared", PolicyNodes: []string{"a", "b", "task"}}
			if mode == ontology.ScopeOverlayFromPredicate {
				want.Scope = model.ScopeSelector{Type: "team", ID: "b"}
				want.Relation = "assigned"
				want.Depth = 1
			}
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("unscoped %+v, %v; want %+v", got, err, want)
			}
			n := f.nodes["a"]
			n.Overlay = "other"
			f.nodes["a"] = n
			got, err = p.Member(t.Context(), "task", &scope)
			if mode == ontology.ScopeOverlayAllAgree {
				if err == nil || !reflect.DeepEqual(got, MemberPolicy{}) {
					t.Fatalf("disagreement %+v, %v", got, err)
				}
			} else if err != nil || !reflect.DeepEqual(got, MemberPolicy{Overlay: "shared", Scope: scope, Relation: "assigned", Depth: 1, PolicyNodes: []string{"a", "b", "task"}}) {
				t.Fatalf("secondary selector changed primary workflow: %+v, %v", got, err)
			}
		})
	}
}

func TestPointPolicyProvesNestedMembershipAcrossPartitions(t *testing.T) {
	doc := declaration(t, true, ontology.ScopeOverlayAllAgree).Effective("").Document()
	s := compilePolicy(t, doc, map[string]ontology.Document{"East": {}, "North": {}})
	nodes := []Node{fixtureNode("task", "issue"), fixtureNode("middle", "circle"), fixtureNode("root", "circle")}
	nodes[1].Overlay, nodes[2].Overlay = "East", "North"
	p, f := pointFixture(t, s, nodes, []Edge{fixtureEdge("task", "middle", "1"), fixtureEdge("middle", "root", "1")})
	scope := model.ScopeSelector{Type: "team", ID: "root"}
	got, err := p.Member(t.Context(), "task", &scope)
	if err != nil || !reflect.DeepEqual(got, MemberPolicy{Overlay: "East", Scope: scope, Relation: "assigned", Depth: 2, PolicyNodes: []string{"middle", "root", "task"}}) {
		t.Fatalf("nested: %+v, %v", got, err)
	}
	middle := model.ScopeSelector{Type: "team", ID: "middle"}
	if n, err := p.Target(t.Context(), middle); err != nil || n.Overlay != "East" || n.SourceOverlay != "North" {
		t.Fatalf("nested target %+v, %v", n, err)
	}
	p.limits.MaxDepth = 1
	if _, err = p.Member(t.Context(), "task", &scope); !errors.Is(err, ErrBudget) {
		t.Fatalf("nested depth: %v", err)
	}
	p.limits = DefaultLimits()
	f.edges["root"] = []Edge{fixtureEdge("root", "middle", "1")}
	if _, err = p.Member(t.Context(), "task", &scope); !errors.Is(err, ErrCycle) {
		t.Fatalf("cross-partition cycle: %v", err)
	}
}

func TestPointPolicyRefusesUnboundOrChangingViews(t *testing.T) {
	doc := declaration(t, false, ontology.ScopeOverlayAllAgree).Effective("").Document()
	s := compilePolicy(t, doc, nil)
	p, f := pointFixture(t, s, []Node{fixtureNode("task", "issue")}, nil)
	legacy, issues := ontology.Compile(doc, nil, nil)
	if len(issues) != 0 {
		t.Fatal(issues)
	}
	f.digest = legacy.Digest()
	if _, err := NewPolicy(legacy, f.binding, f, DefaultLimits()); !errors.Is(err, ErrCoverage) {
		t.Fatalf("unmarked: %v", err)
	}
	f.digest = s.Digest()
	f.read = func(string) { f.binding.WorkflowGeneration++ }
	if got, err := p.Member(t.Context(), "task", nil); !errors.Is(err, ErrCoverage) || !reflect.DeepEqual(got, MemberPolicy{}) {
		t.Fatalf("provider change: %+v %v", got, err)
	}
	f.read = nil
	f.binding = fixtureBinding()
	n := f.nodes["task"]
	n.Revision = "8"
	f.nodes["task"] = n
	if _, err := p.Member(t.Context(), "task", nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("future endpoint: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := p.Member(ctx, "task", nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
}

func TestPointPolicyCreateValidatesCompleteProposedMembership(t *testing.T) {
	doc := declaration(t, false, ontology.ScopeOverlayFromPredicate).Effective("").Document()
	s := compilePolicy(t, doc, nil)
	target := fixtureNode("<new:0>", "circle")
	target.Overlay = "shared"
	p, _ := pointFixture(t, s, []Node{target}, nil)
	scope := model.ScopeSelector{Type: "team", ID: target.ID}
	props := fixtureEdge("", "", "2").Properties
	got, err := p.ForCreate(t.Context(), "issue", scope, "assigned", props)
	if err != nil || got.Overlay != "shared" || got.Target != target || got.Relation != "assigned" || got.Kind != "affiliation" || !slices.Equal(got.PolicyNodes, []string{target.ID}) {
		t.Fatalf("proposed create: %+v, %v", got, err)
	}
	for _, bad := range []struct {
		relation string
		props    model.LinkProperties
	}{{"assigned", nil}, {"unrelated", props}, {"assigned", fixtureEdge("", "", "1").Properties}} {
		if got, err := p.ForCreate(t.Context(), "issue", scope, bad.relation, bad.props); err == nil || !reflect.DeepEqual(got, CreatePolicy{}) {
			t.Fatalf("accepted invalid create %+v, %v", got, err)
		}
	}
	doc.Types["district"] = ontology.Type{Name: "District", Workflow: "issue"}
	doc.ScopeTypes["district"] = ontology.ScopeType{NodeType: "district", Active: ontology.ScopeActivity{StatusCategories: []ontology.Category{ontology.Unstarted}}}
	other := doc.ScopeRelations["assigned"]
	other.TargetScopeTypes = []string{"district"}
	doc.ScopeRelations["other"] = other
	p, _ = pointFixture(t, compilePolicy(t, doc, nil), []Node{target}, nil)
	if _, err := p.ForCreate(t.Context(), "issue", scope, "assigned", props); err == nil {
		t.Fatal("missing required membership in another relation")
	}
}

func TestArchivedMemberRequiresValidatedAbsenceFromActiveScope(t *testing.T) {
	doc := declaration(t, false, ontology.ScopeOverlayFromPredicate).Effective("").Document()
	retired := fixtureNode("retired", "issue")
	retired.Archived = true
	scope := model.ScopeSelector{Type: "team", ID: "current"}
	current := fixtureNode(scope.ID, "circle")
	p, f := pointFixture(t, compilePolicy(t, doc, nil), []Node{retired, current}, nil)
	if got, err := p.Member(t.Context(), retired.ID, &scope); !errors.Is(err, ErrNotMember) || !reflect.DeepEqual(got, MemberPolicy{}) {
		t.Fatalf("archived candidate with no active membership: %+v, %v", got, err)
	}
	edge := fixtureEdge(retired.ID, current.ID, "2")
	f.edges[retired.ID] = []Edge{edge}
	if _, err := p.Member(t.Context(), retired.ID, &scope); !errors.Is(err, ErrInvalid) {
		t.Fatalf("active membership of archived candidate: %v", err)
	}
	edge.Archived = true
	f.edges[retired.ID] = []Edge{edge}
	if _, err := p.Member(t.Context(), retired.ID, &scope); !errors.Is(err, ErrNotMember) {
		t.Fatalf("retired membership: %v", err)
	}
	current.Archived = true
	f.nodes[current.ID] = current
	if _, err := p.Member(t.Context(), retired.ID, &scope); !errors.Is(err, ErrInvalid) {
		t.Fatalf("archived selector: %v", err)
	}
}

func TestPointPolicyProvesAbsenceOnlyForValidScopeAndMembership(t *testing.T) {
	for _, mode := range []string{ontology.ScopeOverlaySelected, ontology.ScopeOverlayFromPredicate, ontology.ScopeOverlayAllAgree} {
		t.Run(mode, func(t *testing.T) {
			doc := declaration(t, false, mode).Effective("").Document()
			nodes := []Node{fixtureNode("task", "issue"), fixtureNode("own", "circle"), fixtureNode("another", "circle")}
			s := compilePolicy(t, doc, nil)
			p, f := pointFixture(t, s, nodes, []Edge{fixtureEdge("task", "own", "2")})
			scope := model.ScopeSelector{Type: "team", ID: "another"}
			if got, err := p.Member(t.Context(), "task", &scope); !errors.Is(err, ErrNotMember) || !reflect.DeepEqual(got, MemberPolicy{}) {
				t.Fatalf("valid absence: %+v, %v", got, err)
			}
			for _, unknown := range []model.ScopeSelector{{Type: "circle", ID: "another"}, {Type: "team", ID: "unknown"}} {
				if _, err := p.Member(t.Context(), "task", &unknown); err == nil || errors.Is(err, ErrNotMember) {
					t.Fatalf("invalid scope %+v: %v", unknown, err)
				}
			}
			bad := fixtureEdge("task", "own", "2")
			bad.Kind = "different"
			f.edges["task"] = []Edge{bad}
			if _, err := p.Member(t.Context(), "task", &scope); err == nil || errors.Is(err, ErrNotMember) {
				t.Fatalf("malformed graph yielded absence: %v", err)
			}
			f.edges["task"] = []Edge{fixtureEdge("task", "own", "2")}
			f.read = func(id string) {
				if id == "another" {
					f.binding.WorkflowGeneration++
				}
			}
			if _, err := p.Member(t.Context(), "task", &scope); !errors.Is(err, ErrCoverage) {
				t.Fatalf("stale negative: %v", err)
			}
		})
	}
}

func TestScopeSelectorValidatesOntologyKeyAndHistoricalIDSpelling(t *testing.T) {
	for _, s := range []model.ScopeSelector{{Type: "custom-team", ID: "Historical.2/A"}, {Type: "部署", ID: "résumé:2"}} {
		if err := s.Validate(); err != nil {
			t.Fatalf("valid selector %+v: %v", s, err)
		}
	}
	for _, s := range []model.ScopeSelector{{Type: "two.parts", ID: "x"}, {Type: "team/", ID: "x"},
		{Type: "team", ID: " padded"}, {Type: "team", ID: ""}, {Type: "", ID: "a"}, {Type: "team", ID: "a\x00b"}} {
		if err := s.Validate(); err == nil {
			t.Fatalf("admitted %+v", s)
		}
	}
}

func TestPointPolicyNestedSelectedTargetNeedsConsistentParentWorkflow(t *testing.T) {
	doc := declaration(t, true, ontology.ScopeOverlaySelected).Effective("").Document()
	s := compilePolicy(t, doc, nil)
	nodes := []Node{fixtureNode("task", "issue"), fixtureNode("middle", "circle"), fixtureNode("one", "circle"), fixtureNode("two", "circle")}
	nodes[1].Overlay = "child-workflow"
	nodes[2].Overlay, nodes[3].Overlay = "parent-workflow", "parent-workflow"
	edges := []Edge{fixtureEdge("task", "middle", "1"), fixtureEdge("middle", "one", "1"), fixtureEdge("middle", "two", "1")}
	p, f := pointFixture(t, s, nodes, edges)
	middle := model.ScopeSelector{Type: "team", ID: "middle"}
	if got, err := p.Member(t.Context(), "task", &middle); err != nil || got.Scope != middle || got.Overlay != "child-workflow" {
		t.Fatalf("direct nested target: %+v, %v", got, err)
	}
	if n, err := p.Target(t.Context(), middle); err != nil || n.SourceOverlay != "parent-workflow" || n.Overlay != "child-workflow" {
		t.Fatalf("nested target workflows: %+v, %v", n, err)
	}
	ancestor := model.ScopeSelector{Type: "team", ID: "one"}
	if _, err := p.Member(t.Context(), "task", &ancestor); !errors.Is(err, ErrCoverage) {
		t.Fatalf("ancestor supplied a direct selection: %v", err)
	}
	n := f.nodes["two"]
	n.Overlay = "different"
	f.nodes["two"] = n
	if _, err := p.Target(t.Context(), middle); !errors.Is(err, ErrCoverage) {
		t.Fatalf("ambiguous governing workflow: %v", err)
	}
}

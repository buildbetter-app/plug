package ontology

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

func scopeDefinition() Document {
	doc := DefaultDocument()
	doc.Types["milestone"] = Type{Name: "Milestone", Workflow: "issue"}
	doc.ScopeTypes = map[string]ScopeType{"portfolio": {NodeType: "milestone", Active: ScopeActivity{StatusCategories: []Category{Unstarted, Started}}}}
	doc.EdgeKinds = map[string]EdgeKind{"allocation": {Properties: map[string]Field{"role": {Type: "enum", Values: []string{"lead", "other"}, Required: true}}}}
	one := 1
	doc.ScopeRelations = map[string]ScopeRelation{"placement": {
		EdgeKind: "allocation", Directed: true, SourceTypes: []string{"issue"}, TargetScopeTypes: []string{"portfolio"},
		Indexes:    []EdgePropertyIndex{{Name: "primary", Key: []string{"source_ref"}, Predicate: map[string]any{"active": true, "properties.role": "lead"}, Include: []string{"target_ref"}}},
		Membership: ScopeMembership{Active: ScopeCardinality{Min: 1}, Predicates: []ScopePredicate{{Property: "role", Equals: "lead", Min: 1, Max: &one}}, Overlay: ScopeOverlay{Mode: ScopeOverlayFromPredicate, Property: "role", Equals: "lead"}},
	}}
	return doc
}

func TestScopeDeclarationsCompileEffectiveOverlayAndDetach(t *testing.T) {
	doc := scopeDefinition()
	r := doc.ScopeRelations["placement"]
	overlay := Document{ScopeRelations: map[string]ScopeRelation{"placement": {EdgeKind: r.EdgeKind, Directed: true, SourceTypes: r.SourceTypes, TargetScopeTypes: r.TargetScopeTypes, Membership: ScopeMembership{Overlay: ScopeOverlay{Mode: ScopeOverlaySelected}}}}}
	s, problems := Compile(doc, map[string]Document{"north": overlay}, nil)
	if len(problems) != 0 || !s.RequiresScopeCoverage() {
		t.Fatalf("compile: %v", problems)
	}
	e := s.Effective("")
	if !e.ActiveScope("portfolio", "milestone", "todo") || e.ActiveScope("portfolio", "issue", "todo") || e.ActiveScope("portfolio", "milestone", "done") {
		t.Fatal("selector did not honor bound type and status")
	}
	first, ok := e.ScopeRelation("placement")
	if !ok {
		t.Fatal("relation missing")
	}
	*first.Membership.Predicates[0].Max = 0
	first.Indexes[0].Predicate["properties.role"] = "other"
	first.TargetScopeTypes[0] = "mutated"
	second, _ := e.ScopeRelation("placement")
	if *second.Membership.Predicates[0].Max != 1 || second.Indexes[0].Predicate["properties.role"] != "lead" || second.TargetScopeTypes[0] != "portfolio" {
		t.Fatal("caller mutated compiled declarations")
	}
	selected, _ := s.Effective("north").ScopeRelation("placement")
	if selected.Membership.Overlay.Mode != ScopeOverlaySelected || len(selected.Indexes) != 0 {
		t.Fatal("overlay definition was not replaced whole")
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = Decode([]byte(strings.Replace(string(raw), `"source_types"`, `"sourceTypes"`, 1))); err == nil {
		t.Fatal("accepted unknown relation member")
	}
}

func TestScopeQueriesResolveOneDeclaredRelation(t *testing.T) {
	doc := scopeDefinition()
	placement := doc.ScopeRelations["placement"]
	for _, ambiguous := range []bool{false, true} {
		if ambiguous {
			// Disjoint source types can legally choose different relations to
			// the same target. A public query spanning both cannot guess one.
			doc.Types["other"] = doc.Types["issue"]
			other := placement
			other.SourceTypes = []string{"other"}
			doc.ScopeRelations["alternate"] = other
		}
		snapshot, problems := Compile(doc, nil, nil)
		if len(problems) != 0 {
			t.Fatal(problems)
		}
		name, ok := snapshot.Effective("").UniqueScopeRelation("portfolio")
		if ambiguous && (ok || name != "") || !ambiguous && (!ok || name != "placement") {
			t.Fatalf("ambiguous=%t relation=%q ok=%t", ambiguous, name, ok)
		}
	}
}

func TestScopeDeclarationsRefuseAmbiguityAndUntypedRules(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*Document, *ScopeRelation)
	}{
		{"duplicate endpoint type pair", func(d *Document, r *ScopeRelation) { d.ScopeRelations["other"] = *r }},
		{"ambiguous selector type", func(d *Document, r *ScopeRelation) { d.ScopeTypes["other"] = d.ScopeTypes["portfolio"] }},
		{"unbound edge kind", func(_ *Document, r *ScopeRelation) { r.EdgeKind = "missing" }},
		{"wrong property type", func(_ *Document, r *ScopeRelation) { r.Membership.Predicates[0].Equals = true }},
		{"invalid equality value", func(_ *Document, r *ScopeRelation) { r.Membership.Predicates[0].Equals = "other-role" }},
		{"missing exact overlay rule", func(_ *Document, r *ScopeRelation) { r.Membership.Predicates[0].Max = nil }},
		{"impossible count", func(_ *Document, r *ScopeRelation) { n := 0; r.Membership.Active.Max = &n }},
		{"nested disabled", func(_ *Document, r *ScopeRelation) { r.SourceTypes = []string{"milestone"} }},
		{"target is ordinary type", func(_ *Document, r *ScopeRelation) { r.TargetScopeTypes = []string{"milestone"} }},
		{"unknown category", func(d *Document, _ *ScopeRelation) {
			s := d.ScopeTypes["portfolio"]
			s.Active.StatusCategories = []Category{"invented"}
			d.ScopeTypes["portfolio"] = s
		}},
		{"incompatible index filter", func(_ *Document, r *ScopeRelation) { r.Indexes[0].Predicate["properties.role"] = false }},
		{"inactive index", func(_ *Document, r *ScopeRelation) { r.Indexes[0].Predicate["active"] = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := scopeDefinition()
			r := d.ScopeRelations["placement"]
			tc.edit(&d, &r)
			d.ScopeRelations["placement"] = r
			if _, p := Compile(d, nil, nil); len(p) == 0 {
				t.Fatal("invalid scope declaration compiled")
			}
		})
	}
}

func TestUnversionedFieldOwnershipCoversEveryOverlayAndProviderSlot(t *testing.T) {
	base := DefaultDocument()
	flow := base.Workflows["issue"]
	flow.Transitions = nil
	base.Workflows["issue"] = flow
	base.Types["device"] = Type{Name: "Device", Workflow: "issue"}
	device := base.Types["device"]
	device.Fields = map[string]Field{
		"title":   {Type: "string", Owner: "editor"},
		"labels":  {Type: "strings", Owner: "editor"},
		"blocked": {Type: "boolean", Owner: "editor"},
		"code":    {Type: "string", Owner: "editor", Default: "X"},
	}
	overlay := Document{Types: map[string]Type{
		"device":     device,
		"calibrated": {Name: "Calibrated", Workflow: "issue", Fields: map[string]Field{"seal": {Type: "string", Required: true, Owner: "editor"}}},
	}}
	snapshot, issues := Compile(base, map[string]Document{"north": overlay}, PluginCatalog{"editor": true})
	if len(issues) != 0 {
		t.Fatal(issues)
	}
	empty := UnversionedFieldImage{Type: "device"}
	alias := UnversionedFieldImage{Type: "device", Title: "Assigned"}
	legacy := snapshot.UnversionedFieldPolicy()
	if err := legacy.CheckChange(UnversionedFieldChange{After: alias}); err != nil {
		t.Fatal("pre-migration provider contract", err)
	}
	revision := model.Natural64(1)
	snapshot, issues = snapshot.AtSourceRevision(revision, &revision)
	if len(issues) != 0 {
		t.Fatal(issues)
	}
	policy := snapshot.UnversionedFieldPolicy()
	for _, image := range []UnversionedFieldImage{
		alias,
		{Type: "device", Labels: []string{"red"}},
		{Type: "device", Blocked: true},
		{Type: "device", Fields: map[string]any{"code": nil}},
	} {
		for _, change := range []UnversionedFieldChange{
			{After: image}, {Before: empty, After: image}, {Before: image, After: empty},
			{Before: image, After: UnversionedFieldImage{Type: "other", Fields: image.Fields}},
		} {
			if err := policy.CheckChange(change); err == nil {
				t.Fatalf("accepted change to owned field: %+v", change)
			}
		}
		if err := policy.CheckChange(UnversionedFieldChange{Before: image, After: image}); err != nil {
			t.Fatal("retaining existing value", err)
		}
	}
	if err := policy.CheckChange(UnversionedFieldChange{After: empty}); err != nil {
		t.Fatal("optional owner field can be omitted", err)
	}
	if err := policy.CheckChange(UnversionedFieldChange{After: UnversionedFieldImage{Type: "calibrated"}}); err == nil {
		t.Fatal("created a type with required owner field")
	}
}

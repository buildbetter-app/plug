package service

import (
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
)

func TestScopeSelectorRequiresTypedAddress(t *testing.T) {
	for _, selector := range []ScopeSelector{
		{},
		{Type: "project", ID: "p"},
		{Type: "project", Relation: "scope"},
		{Type: "project", ID: "p", Relation: "scope", Nested: true},
	} {
		err := selector.Validate()
		if selector.ID == "p" && selector.Relation == "scope" {
			if err != nil {
				t.Fatalf("valid selector refused: %v", err)
			}
			continue
		}
		if err == nil {
			t.Fatalf("incomplete selector accepted: %+v", selector)
		}
	}
}

func TestScopeBudgetDefaultsAndBounds(t *testing.T) {
	got, err := (ScopeBudget{}).normalized()
	if err != nil || got.MaxCandidates != defaultScopeCandidates || got.MaxDepth != defaultScopeDepth || got.MaxWork != defaultScopeWork {
		t.Fatalf("defaults=%+v err=%v", got, err)
	}
	if _, err := (ScopeBudget{MaxCandidates: defaultScopeCandidates + 1}).normalized(); err == nil {
		t.Fatal("accepted candidate budget above certified bound")
	}
}

func TestScopeCommitmentBindsSelectorOntologyAndMembers(t *testing.T) {
	marker := model.Natural64(1)
	snapshot, issues := ontology.Source{Base: ontology.DeclaredDefaultDocument(), MigrationRevision: &marker}.Candidate(marker)
	if len(issues) != 0 {
		t.Fatal(issues)
	}
	selector := ScopeSelector{Type: "project", ID: "p", Relation: "scope"}
	one := scopeCommitment(selector, snapshot, []string{"a", "b"})
	two := scopeCommitment(selector, snapshot, []string{"a", "c"})
	if !strings.HasPrefix(one, "scope:v1:") || len(one) != len("scope:v1:")+64 || one == two {
		t.Fatalf("commitments one=%q two=%q", one, two)
	}
}

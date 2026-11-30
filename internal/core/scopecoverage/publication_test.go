package scopecoverage

import (
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func TestEndpointStatusPolicyIncludesEveryScopeOverlay(t *testing.T) {
	base := ontology.DefaultDocument()
	base.Types["team"] = ontology.Type{Name: "Team", Workflow: "issue"}
	base.ScopeTypes = map[string]ontology.ScopeType{
		"group": {NodeType: "team", Active: ontology.ScopeActivity{StatusCategories: []ontology.Category{ontology.Unstarted}}},
	}
	overlay := ontology.Document{ScopeTypes: map[string]ontology.ScopeType{
		"group": {NodeType: "team", Active: ontology.ScopeActivity{StatusCategories: []ontology.Category{ontology.Started}}},
	}}
	snapshot, problems := ontology.Compile(base, map[string]ontology.Document{"other": overlay}, nil)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	policy := endpointStatusPolicy(snapshot, []string{"", "other"})
	if !policy.Equivalent("issue", "todo", "done") || !policy.Equivalent("team", "done", "failed") {
		t.Fatal("scope-neutral status changes require a closure refresh")
	}
	if policy.Equivalent("team", "todo", "done") || policy.Equivalent("team", "done", "in_progress") {
		t.Fatal("status changes affecting base or overlay admission preserved coverage")
	}
}

func TestProviderGenerationsMatchRequiresReceiptOnlyProof(t *testing.T) {
	const namespace = driver.SourcePlaneWorkflowNamespaceV1
	const publication = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	cert := Certificate{
		PublicationDigest: publication,
		StoreID:           "store",
		Incarnation:       "incarnation",
		Revision:          model.Natural64(7),
		WorkflowNamespace: namespace,
		ProviderGenerations: map[string]uint64{
			namespace: 4,
		},
	}
	evidence := driver.EdgePropertyCertificate{
		PublicationDigest: publication,
		StoreID:           cert.StoreID,
		Incarnation:       cert.Incarnation,
		Revision:          model.Natural64(8),
		Generation:        cert.Revision,
		ProviderGenerations: map[string]uint64{
			namespace: 5,
		},
		ObservedInventory: map[string]uint64{
			namespace: 5,
		},
	}
	if providerGenerationsMatch(evidence, cert, publication) {
		t.Fatal("unrefreshed workflow generation bypassed the closure fence")
	}
	evidence.ReceiptProgress = &driver.EdgePropertyReceiptProgress{
		StoreID:           cert.StoreID,
		Incarnation:       cert.Incarnation,
		PublicationDigest: publication,
		Installation:      cert.Revision,
		Namespace:         namespace,
		Base:              4,
		Through:           5,
	}
	if !providerGenerationsMatch(evidence, cert, publication) {
		t.Fatal("verified receipt-only generation advance was rejected")
	}
	evidence.ReceiptProgress.PublicationDigest = strings.Repeat("b", 64)
	if providerGenerationsMatch(evidence, cert, publication) {
		t.Fatal("receipt proof with a different publication was accepted")
	}
}

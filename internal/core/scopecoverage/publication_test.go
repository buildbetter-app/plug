package scopecoverage

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/scopeclosure"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

type unavailableClosureReader struct {
	Reader
	err error
}

func (r unavailableClosureReader) Snapshot() driver.View {
	at := model.Natural64(1)
	return driver.View{At: &at}
}

func (r unavailableClosureReader) EdgePropertyCoverage(context.Context, string) (driver.EdgePropertyCertificate, error) {
	return driver.EdgePropertyCertificate{}, r.err
}

func TestClosureCoverageRefusalsAllowRebuildPlanning(t *testing.T) {
	ctx := t.Context()
	for _, err := range []error{scopeclosure.ErrCoverage, driver.ErrUnsupported, driver.ErrCheckpointConflict, driver.ErrTxClosed} {
		t.Run(err.Error(), func(t *testing.T) {
			reader := unavailableClosureReader{err: err}
			var row driver.Record
			var compiled ontology.Snapshot
			var want error
			if err == driver.ErrTxClosed {
				want = err
			}
			if covered, got := ClosureCovers(ctx, reader, row, compiled); covered || !errors.Is(got, want) {
				t.Fatalf("closure coverage: covered=%v, err=%v, want %v", covered, got, want)
			}
			if _, got := ReadClosure(ctx, reader, row, compiled, ""); !errors.Is(got, err) {
				t.Fatalf("closure read: got %v, want %v", got, err)
			}
		})
	}
}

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

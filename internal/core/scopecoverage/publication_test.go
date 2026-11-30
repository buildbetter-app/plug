package scopecoverage

import (
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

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

func TestForwardWorkflowGenerationRequiresAnEmptyClosure(t *testing.T) {
	const namespace = driver.SourcePlaneWorkflowNamespaceV1
	if !forwardWorkflowGeneration(map[string]uint64{namespace: 2}, map[string]uint64{namespace: 1}, namespace) {
		t.Fatal("forward workflow generation was not recognized")
	}
	if forwardWorkflowGeneration(map[string]uint64{namespace: 2, "other": 1}, map[string]uint64{namespace: 1}, namespace) {
		t.Fatal("unadmitted contributor was accepted")
	}
}

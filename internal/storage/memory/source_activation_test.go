package memory

import (
	"context"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/conformance/sourceactivation"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/testclock"
)

func TestSourceCoverageOntologyFirstLifecycle(t *testing.T) {
	s := New()
	defer s.Close()
	sourceactivation.OntologyFirst(t, s, sourceLease(t, s))
}

func TestSourceCoverageLegacyStartupUpgrade(t *testing.T) {
	s := New()
	defer s.Close()
	sourceactivation.LegacyUpgrade(t, s, sourceLease(t, s), func() {
		// The old ontology-only publisher left both domains unbuilt.
		next := s.state.fork()
		next.hierarchy = newHierarchyIndex(next.meta.Incarnation)
		next.sourceLinks = newSourceLinkIndex(next.meta.Incarnation)
		s.state = next
	})
}

func TestSourceCoverageNativeOntologyFirst(t *testing.T) {
	s := New()
	defer s.Close()
	sourceactivation.NativeOntologyFirst(t, s, sourceLease(t, s))
}

func TestNativeEvidenceBlobs(t *testing.T) {
	s := New()
	defer s.Close()
	sourceactivation.NativeEvidenceBlobs(t, s, sourceLease(t, s))
}

func TestSourceCoverageIndependentStartupUpgrade(t *testing.T) {
	s := New()
	defer s.Close()
	lease := sourceLease(t, s)
	sourceactivation.ParentOnlyUpgrade(t, s, lease)
}

func TestSourceCoverageStartupGapRefuses(t *testing.T) {
	s := New()
	defer s.Close()
	lease := sourceLease(t, s)
	a := sourceRef("pl-a")
	tx, h := beginSourceTest(t, s, lease, a)
	if err := tx.PutGraphRecord(context.Background(), sourceRecord(a.ID, `{}`), nil, nil); err != nil {
		t.Fatal(err)
	}
	commitSourceTest(t, tx, h)
	next := s.state.fork()
	next.meta.Head = model.Natural64(2)
	s.state = next
	sourceactivation.GapRefuses(t, s, lease)
}

func TestSourceCoverageBuildLeaseRenewal(t *testing.T) {
	for _, lose := range []bool{false, true} {
		name := "renewed"
		if lose {
			name = "expired"
		}
		t.Run(name, func(t *testing.T) {
			clock := testclock.New(t, time.Date(2037, 3, 29, 0, 0, 0, 0, time.UTC))
			s, err := NewWithOptions(Options{Clock: clock.Now})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			lease, err := s.Lease(context.Background(), "source-backfill", driver.LeaseTTL)
			if err != nil {
				t.Fatal(err)
			}
			sourceactivation.RenewalBoundary(t, s, lease, func(delta time.Duration) { clock.Advance(t, delta) }, lose)

			if lose && (hierarchyReady(s.state.hierarchy) || sourceLinksReady(s.state.sourceLinks)) {
				t.Fatal("failed build published an immutable index root")
			}

		})
	}
}

func TestDeclaredEdgePropertyIndexPublicationHistoryAndReopen(t *testing.T) {
	s := New()
	defer s.Close()
	sourceactivation.EdgeProperties(t, s, sourceLease(t, s))
}

func TestImportedSourceEdgeCommitFence(t *testing.T) {
	s := New()
	defer s.Close()
	sourceactivation.ImportedSourceEdges(t, s, sourceLease(t, s))
}

func TestScopeCoverageAcrossReceiptOnlyCheckpointCAS(t *testing.T) {
	s := New()
	defer s.Close()
	sourceactivation.ReceiptCoverage(t, s, sourceLease(t, s))
}

func TestNodeNamesUniqueAcrossHistoryAndReopen(t *testing.T) {
	s := New()
	defer s.Close()
	sourceactivation.NodeNames(t, s, sourceLease(t, s))
}

func TestPropertyClosureIntervalStopsAtTopologyChange(t *testing.T) {
	store := New()
	defer store.Close()
	ctx := t.Context()
	edge, err := recordKey(sourceRef("membership-edge"))
	if err != nil {
		t.Fatal(err)
	}
	store.state.meta.Head = "1"
	store.state.kinds[edge] = "edge"
	store.state.propertyRoots = []*propertyRoot{{at: 1, closureSource: sourceRef("protected-source"), cert: driver.EdgePropertyCertificate{Generation: "1", ClosureThrough: "1"}}}
	for _, step := range []struct {
		head, through model.Revision
		records       map[string]*driver.Record
	}{
		{"2", "2", nil}, // scoped terminal receipt
		{"3", "2", map[string]*driver.Record{edge: nil}},
		{"4", "2", nil}, // a subsequent receipt must not bridge the removed edge
	} {
		next := store.state.fork()
		next.meta.Head = step.head
		tx := &transaction{store: store, records: step.records}
		if err := tx.publishProperties(ctx, next); err != nil {
			t.Fatal(err)
		}
		if got := next.propertyRoots[len(next.propertyRoots)-1].cert.ClosureThrough; got != step.through {
			t.Fatalf("Head %s certified closure through %s, want %s", step.head, got, step.through)
		}
		store.state = next
	}
	if store.state.propertyRoots[0].cert.ClosureThrough != "1" {
		t.Fatal("a later Head mutated historical closure evidence")
	}
}

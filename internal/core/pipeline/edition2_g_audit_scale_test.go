package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/memory"
)

type spyInverseStore struct {
	driver.Store
	failFullQuery bool
	queryCalls    int
	inverseCalls  int
}

type spyInverseReader struct {
	driver.Reader
	parent *spyInverseStore
}

func (s *spyInverseStore) Read(ctx context.Context, view driver.View) (driver.Reader, error) {
	r, err := s.Store.Read(ctx, view)
	if err != nil {
		return nil, err
	}
	return &spyInverseReader{Reader: r, parent: s}, nil
}

func (r *spyInverseReader) Query(ctx context.Context, q driver.Query) (driver.Page[driver.Record], error) {
	r.parent.queryCalls++
	if r.parent.failFullQuery {
		return driver.Page[driver.Record]{}, errors.New("unexpected full-store Query during audited transition")
	}
	return r.Reader.Query(ctx, q)
}

func (r *spyInverseReader) InverseSourceLinks(ctx context.Context, targets []model.Ref, kinds []driver.IncomingLinkKind, excluded []model.Ref, limit int) ([]driver.Record, bool, error) {
	r.parent.inverseCalls++
	inv, ok := r.Reader.(driver.InverseSourceLinksReader)
	if !ok {
		return nil, false, driver.ErrUnsupported
	}
	return inv.InverseSourceLinks(ctx, targets, kinds, excluded, limit)
}

type stubConditionalAudit struct {
	ontRef model.Ref
	ontRev model.Revision
}

func (a stubConditionalAudit) DecideConditional(_ context.Context, _ port.Change, _ port.SnapshotReader) (port.ConditionalDecision, error) {
	proj := model.Ref{ID: "local"}
	return port.ConditionalDecision{
		Ontology: model.OntologyPin{Ref: a.ontRef, Revision: a.ontRev, Digest: "0000000000000000000000000000000000000000000000000000000000000000", Project: &proj},
		Before:   model.ConditionDecision{Status: "todo", Category: "unstarted"},
		After:    model.ConditionDecision{Status: "done", Category: "completed", Outcome: "success", Terminal: true, Satisfied: false},
	}, nil
}

// TestAuditConditionalEdgesUsesIndexedInverseSourceLinksWithoutFullScan verifies
// that prepareAudit queries conditional-blocks dependents via InverseSourceLinks
// when supported by the driver, avoiding the 20,000-bead full-store Query cap
// on ordinary status transitions.
func TestAuditConditionalEdgesUsesIndexedInverseSourceLinksWithoutFullScan(t *testing.T) {
	ctx := context.Background()
	baseStore := memory.New()
	lease, err := baseStore.Lease(ctx, "audit-scale-test", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	spy := &spyInverseStore{Store: baseStore}
	now := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
	// Seed an ontology source record and two beads (blocker + conditional dependent).
	ontRef := model.RefByID("ontology/test", "0")
	blockerRef := model.RefByID("pl-blocker", "0")
	depRef := model.RefByID("pl-dep", "0")
	blockerBody, _ := (Document{ID: "pl-blocker", Project: "local", Type: "issue", CreatedAt: &now, Fields: map[string]any{"status": "todo", "title": "B"}}).Body()
	depBody, _ := (Document{ID: "pl-dep", Project: "local", Type: "issue", CreatedAt: &now, Fields: map[string]any{"status": "todo", "title": "D"}, Links: []Link{{To: blockerRef, Kind: "conditional-blocks", TargetKind: model.LinkTargetLocal}}}).Body()
	commitEntry, err := conformance.Seed(ctx, baseStore, lease, driver.ChangesetHeader{
		AttemptID: "seed-1", Kind: model.ChangesetWrite, Time: now,
		Principal: model.PrincipalRef{Kind: "anonymous", ID: "anonymous"},
	}, []conformance.FixtureChange{
		{Ref: ontRef, Kind: "ontology", Op: model.OpCreate, Body: json.RawMessage(`{}`)},
		{Ref: blockerRef, Kind: "bead", Op: model.OpCreate, Body: blockerBody},
		{Ref: depRef, Kind: "bead", Op: model.OpCreate, Body: depBody},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := BuildSourceIndexes(ctx, baseStore, lease); err != nil {
		t.Fatal(err)
	}

	// Now enable failFullQuery so ANY fallback to auditGraph's full-store Query FAILS the test!
	spy.failFullQuery = true
	w := New(spy, lease,
		WithClock(func() time.Time { return now.Add(time.Second) }),
		WithOntology(testOntology{}),
		WithOntologyAudit(stubConditionalAudit{ontRef: ontRef, ontRev: commitEntry.Revision}),
	)
	meta := model.WriteMeta{Method: "bead.close", Project: "local", IdempotencyKey: "550e8400-e29b-41d4-a716-446655440099", Agent: "a1"}
	cs := model.ChangeSet{Ops: []model.Op{
		{Kind: model.OpPatch, Patch: &model.PatchOp{Target: blockerRef, Fields: map[string]any{"status": "done"}}},
	}}
	out, err := w.ApplyWithOutcome(ctx, model.PrincipalRef{Kind: "anonymous", ID: "anonymous"}, cs, meta)
	if err != nil {
		t.Fatalf("audited status transition failed (queryCalls=%d inverseCalls=%d): %v", spy.queryCalls, spy.inverseCalls, err)
	}
	if spy.queryCalls != 0 {
		t.Fatalf("expected 0 full-store Query calls when InverseSourceLinks is available, got %d", spy.queryCalls)
	}
	if spy.inverseCalls == 0 {
		t.Fatalf("expected indexed InverseSourceLinks to be used, got 0 calls")
	}

	// Verify the conditional unmet event WAS emitted for pl-dep!
	r, err := baseStore.Read(ctx, driver.View{Incarnation: commitEntry.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	entries, err := r.Changesets(ctx, nil, 10)
	if err != nil {
		t.Fatal(err)
	}
	foundUnmet := false
	for _, entry := range entries {
		if entry.Revision == out.Commit.Revision {
			for _, ev := range entry.Events {
				if ev.Type == model.EventDependencyConditionUnmet && ev.Resource.Ref.ID == "pl-dep" {
					foundUnmet = true
				}
			}
		}
	}
	if !foundUnmet {
		t.Fatal("expected EventDependencyConditionUnmet for pl-dep via indexed InverseSourceLinks path")
	}
}

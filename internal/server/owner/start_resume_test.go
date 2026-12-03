package owner

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/authorityfloor"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

var termAgent = model.PrincipalRef{Kind: "agent", ID: "agent:owner-term", Sponsor: &model.PrincipalRef{Kind: "user", ID: "user:owner-term"}}

// TestStartResumesItsOwnInterruptedStart wraps the journal store so that the
// start publication of term 1 reports driver.ErrIndeterminate, once after
// its COMMIT published the start record and once (the control) after the
// transaction rolled back without COMMIT. When the owner cannot decide the
// outcome (its drain of the journal lock is refused), Start fails with the
// unknown outcome and admission stays latched; a second Start of the same
// instance then resumes term 1 under the same registry operation, with the
// fence open but still latched, Recover clears the latch and Close seals the
// term. When the owner can decide the outcome, a published start opens the
// term at once, and a rolled-back start returns ErrNotPublished with the
// latch recovered and is resumed by the next Start.
func TestStartResumesItsOwnInterruptedStart(t *testing.T) {
	for _, tc := range []struct {
		name      string
		fault     journalFault
		undecided bool
	}{
		{name: "published/undecided", fault: faultLandsUnknown, undecided: true},
		{name: "published/resolved", fault: faultLandsUnknown},
		{name: "rolled-back/undecided", fault: faultDropsUnknown, undecided: true},
		{name: "rolled-back/resolved", fault: faultDropsUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newTermHarness(t)
			published := tc.fault == faultLandsUnknown
			h.faults.arm(tc.fault, tc.undecided)
			mark := h.recorder.Mark()
			first, err := h.owner.Start(h.ctx)
			if h.faults.firedCount() != 1 {
				t.Fatalf("the start publication fault fired %d times", h.faults.firedCount())
			}
			registry := h.floor.state().Current
			if registry.Term != 1 || registry.Status != authorityfloor.StatusOpen || registry.Owner != termOwner {
				t.Fatalf("registry after the first start = %+v", registry)
			}
			resolved := ownerEvents(h.recorder, mark, EventJournalResolved)
			if len(resolved) != 1 || resolved[0].Method != "owner.start" || resolved[0].Stream != registry.Operation {
				t.Fatalf("journal_resolved after the first start = %+v", resolved)
			}
			local, _ := h.journal()
			entry := local.termEntry(1)
			if published != (entry != nil) || entry != nil && (entry.Close != nil || entry.Open.Operation != registry.Operation) {
				t.Fatalf("journal term 1 after the first start = %+v (published %v)", entry, published)
			}

			switch {
			case tc.undecided:
				// The outcome stays unknown: Start fails and admission stays
				// latched until the resumed start and Recover.
				if _, unknown := driver.Indeterminate(err); !unknown {
					t.Fatalf("first start = %+v %v; want the unknown outcome", first, err)
				}
				if resolved[0].Error != ResolvedUnknown {
					t.Fatalf("the undecided outcome resolved as %+v", resolved[0])
				}
				if status := h.owner.Fence().Status(); status.Phase != publication.PhaseNew || !status.Latched {
					t.Fatalf("fence after the undecided start = %+v", status)
				}
			case published:
				// The published start record is read back: the term opens.
				if err != nil || first.Term != 1 || first.Operation != registry.Operation {
					t.Fatalf("first start = %+v %v; want term 1 opened", first, err)
				}
				if resolved[0].Error != ResolvedCommitted {
					t.Fatalf("the published start resolved as %+v", resolved[0])
				}
			default:
				// The rolled-back start is resolved: nothing was published and
				// the latch is recovered.
				if !errors.Is(err, ErrNotPublished) {
					t.Fatalf("first start = %+v %v; want ErrNotPublished", first, err)
				}
				if resolved[0].Error != ResolvedNotCommitted {
					t.Fatalf("the rolled-back start resolved as %+v", resolved[0])
				}
				if status := h.owner.Fence().Status(); status.Phase != publication.PhaseNew || status.Latched {
					t.Fatalf("fence after the resolved rollback = %+v", status)
				}
			}
			if !tc.undecided {
				recovered := fenceEvents(h.recorder, mark, publication.EventLatchRecovered)
				if len(recovered) != 1 || recovered[0].Seq < resolved[0].Seq {
					t.Fatalf("latch recovery after the resolved start = %+v (resolved %+v)", recovered, resolved[0])
				}
			}

			if !published || tc.undecided {
				second, err := h.owner.Start(h.ctx)
				if err != nil || second.Term != 1 || second.Operation != registry.Operation || second.Signature != registry.Signature {
					t.Fatalf("second start = %+v %v; want the resumed term 1 %+v", second, err, registry)
				}
			}
			status := h.owner.Fence().Status()
			if status.Phase != publication.PhaseOpen || status.Term != 1 || status.Latched != tc.undecided {
				t.Fatalf("fence after the start = %+v; want term 1 open, latched %v", status, tc.undecided)
			}
			if tc.undecided {
				if err := h.owner.Recover(h.ctx); err != nil {
					t.Fatalf("Recover after the resumed start: %v", err)
				}
				if !h.owner.Fence().Serving() {
					t.Fatalf("Recover left the fence %+v", h.owner.Fence().Status())
				}
			}
			closed, err := h.owner.Close(h.ctx)
			if err != nil || closed.Status != authorityfloor.StatusClosed || closed.Term != 1 {
				t.Fatalf("close after the resumed start = %+v %v", closed, err)
			}
			local, _ = h.journal()
			if entry := local.termEntry(1); entry == nil || entry.Close == nil || len(local.Terms) != 1 {
				t.Fatalf("journal terms after close = %+v", local.Terms)
			}
			if current := h.floor.state().Current; current.Term != 1 || current.Status != authorityfloor.StatusClosed {
				t.Fatalf("registry after close = %+v", current)
			}
		})
	}
}

// TestStartRefusesAStoreRestoredFromBeforeItsFirstTerm restores a store from
// a backup taken before its first start, after term 1 wrote a bead and
// closed cleanly with no stop. The restored store has the same lineage and
// an empty owner journal, and the external floor has no entry, so only the
// term history shows that the store lost term 1: Start refuses with
// ErrContinuity, the registry opens no term 2, and the owner answers 503
// lease_not_held on the wire. The control restores a backup taken after the
// clean close, which opens term 2.
func TestStartRefusesAStoreRestoredFromBeforeItsFirstTerm(t *testing.T) {
	h := newTermHarness(t)
	beforeStart := h.backup()
	if term := h.start(); term.Term != 1 {
		t.Fatalf("first term = %+v", term)
	}
	writer, reader := h.issue(termAgent), h.issue(termUser)
	created := h.call(writer, "bead.create", map[string]any{"type": "issue", "fields": map[string]any{"title": "written in term 1"},
		"_meta": map[string]any{"project": termProject, "idempotencyKey": idempotencyKey("owner-term-1-bead"), "return": "full"}})
	var commit model.Commit
	if created.status != http.StatusOK || created.Error != nil || json.Unmarshal(created.Result, &commit) != nil || len(commit.Results) != 1 {
		t.Fatalf("bead.create in term 1: HTTP %d %s", created.status, created.raw)
	}
	bead := commit.Results[0].Ref
	if closed, err := h.owner.Close(h.ctx); err != nil || closed.Term != 1 || closed.Entries != 0 {
		t.Fatalf("clean close of term 1 = %+v %v", closed, err)
	}
	afterClose := h.backup()

	h.restore(beforeStart)
	if local, generation := h.journal(); generation != 0 || len(local.Terms) != 0 {
		t.Fatalf("the restored journal has generation %d and terms %+v", generation, local.Terms)
	}
	_, err := h.owner.Start(h.ctx)
	if !errors.Is(err, ErrContinuity) || !strings.Contains(err.Error(), "the registry's term 1 is ahead of the local term 0") {
		t.Fatalf("start on the restored store = %v; want the registry ahead of the empty journal", err)
	}
	if current := h.floor.state().Current; current.Term != 1 || current.Status != authorityfloor.StatusClosed {
		t.Fatalf("the refused start changed the registry: %+v", current)
	}
	refused := h.call(reader, "bead.ready", map[string]any{"limit": 5})
	if refused.status != http.StatusServiceUnavailable || refused.Error == nil || refused.Error.Data.Code != "lease_not_held" || len(refused.Result) != 0 {
		t.Fatalf("bead.ready on the refused owner: HTTP %d %s; want 503 lease_not_held", refused.status, refused.raw)
	}
	if status := h.owner.Fence().Status(); status.Phase != publication.PhaseNew || status.Term != 0 {
		t.Fatalf("fence after the refused start = %+v", status)
	}

	// Control: the backup taken after the clean close starts term 2.
	h.restore(afterClose)
	if next := h.start(); next.Term != 2 {
		t.Fatalf("start on the store restored after the clean close = %+v", next)
	}
	if got := h.call(reader, "bead.get", map[string]any{"id": bead}); got.status != http.StatusOK || got.Error != nil || len(got.Result) == 0 {
		t.Fatalf("bead.get of the term 1 bead in term 2: HTTP %d %s", got.status, got.raw)
	}
}

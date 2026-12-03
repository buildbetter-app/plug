package owner

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authorityfloor"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/publication"
)

// chainedJournal is TEST-ONLY journal data: stops credential stops chained
// exactly as commitStop chains them (stop ID, receipt digest, predecessor
// and chain digest from the lineage's genesis), the first half in term 1 and
// the rest in term 2. It holds no open or close receipts and no
// confirmations: closeRequest reads only the floor fields of the stops and
// the term sequences.
func chainedJournal(installation, lineage string, stops int) journalState {
	state := journalState{Version: journalVersion, Installation: installation, Lineage: lineage}
	first := stops / 2
	state.Terms = []termEntry{{Term: 1, Sequence: uint64(first)}, {Term: 2, Sequence: uint64(stops - first)}}
	initiator := model.PrincipalRef{Kind: "user", ID: "user:owner-close"}
	for i := range stops {
		term, sequence := uint64(1), uint64(i+1)
		if i >= first {
			term, sequence = 2, uint64(i-first+1)
		}
		request := StopRequest{RequestID: fmt.Sprintf("close-size-%d", i), Class: ClassSelf, Initiator: initiator,
			Key: publication.CredentialKey(fmt.Sprintf("close-size-token-%d", i)), Lifetime: LifetimeCredential}
		stop := stopEntry{
			StopID: stopID(installation, request.Key, request.Lifetime), Key: string(request.Key), Lifetime: request.Lifetime,
			Term: term, Sequence: sequence, Class: request.Class, RequestID: request.scope(), RequestDigest: request.digest(),
			Initiator: &initiator, Previous: state.chain(installation, lineage),
		}
		stop.Receipt = receiptDigest(installation, stop)
		stop.Chain = authorityfloor.ChainDigest(installation, stop.floorEntry())
		state.Stops = append(state.Stops, stop)
	}
	return state
}

// copyJournal returns a deep copy of state.
func copyJournal(t *testing.T, state journalState) journalState {
	t.Helper()
	body, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	var out journalState
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestCloseRequestBindsAnyFloorAtAFixedSize: the owner's close of the open
// term binds the term's final sequence, the journal chain digest recomputed
// from genesis, the floor root and the entry count, and lists no entries,
// so its size does not grow with the floor. At 3,000 local stops, listing
// the floor alone would exceed the registry's request limit. A local
// journal that is not one chain from genesis is refused before any request
// exists.
func TestCloseRequestBindsAnyFloorAtAFixedSize(t *testing.T) {
	t.Parallel()
	const installation, lineage = "inst-owner-close", "lineage-owner-close"
	o := &Owner{cfg: Config{Binding: Binding{Installation: installation, Owner: "owner-close-a"}}, lineage: lineage, term: authorityfloor.TermReceipt{Term: 2}}
	for _, stops := range []int{0, 1, 3000} {
		local := chainedJournal(installation, lineage, stops)
		entries := local.floorEntries()
		request, err := o.closeRequest(local)
		if err != nil {
			t.Fatalf("%d stops: %v", stops, err)
		}
		want := authorityfloor.CloseRequest{
			Installation: installation, Owner: "owner-close-a", Term: 2, Sequence: uint64(stops - stops/2),
			Chain: local.chain(installation, lineage), Root: authorityfloor.FloorRoot(installation, entries), Entries: stops,
		}
		want.OperationID = closeOperation(want)
		if request != want {
			t.Fatalf("%d stops: close request %+v, want %+v", stops, request, want)
		}
		body, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		if len(body) > 1024 {
			t.Fatalf("%d stops: the close request is %d bytes", stops, len(body))
		}
		if stops == 3000 {
			listed, err := json.Marshal(entries)
			if err != nil {
				t.Fatal(err)
			}
			if len(listed) <= authorityfloor.MaxRequestBytes {
				t.Fatalf("the listed floor is %d bytes, not beyond the %d-byte request limit", len(listed), authorityfloor.MaxRequestBytes)
			}
		}
	}

	// Changes that keep the root, the entry count and the last entry's
	// stored chain digest still break the chain from genesis.
	original := chainedJournal(installation, lineage, 3000)
	for name, tamper := range map[string]func(*journalState){
		"receipt digest": func(s *journalState) { s.Stops[0].Receipt = s.Stops[1].Receipt },
		"predecessor":    func(s *journalState) { s.Stops[1500].Previous = s.Stops[1498].Chain },
		"journal order":  func(s *journalState) { s.Stops[10], s.Stops[11] = s.Stops[11], s.Stops[10] },
	} {
		local := copyJournal(t, original)
		tamper(&local)
		if authorityfloor.FloorRoot(installation, local.floorEntries()) != authorityfloor.FloorRoot(installation, original.floorEntries()) ||
			local.chain(installation, lineage) != original.chain(installation, lineage) || len(local.Stops) != len(original.Stops) {
			t.Fatalf("%s: the change is visible in the root, the count or the stored final chain", name)
		}
		if _, err := o.closeRequest(local); !errors.Is(err, ErrContinuity) {
			t.Fatalf("%s: close request over a broken chain: %v, want %v", name, err, ErrContinuity)
		}
	}
}

// saveJournal is a TEST-ONLY store write: it replaces the owner journal
// checkpoint at generation with state, as a damaged or partially restored
// store would, and returns the new generation.
func (f *stopFixture) saveJournal(generation uint64, state journalState) uint64 {
	f.t.Helper()
	body, err := json.Marshal(state)
	if err != nil {
		f.t.Fatal(err)
	}
	checkpoints, err := f.owner.journal.checkpoints()
	if err != nil {
		f.t.Fatal(err)
	}
	saved, err := checkpoints.SaveCheckpoint(f.ctx, f.owner.journal.lease, f.owner.journal.key(), generation, body)
	if err != nil {
		f.t.Fatalf("TEST-ONLY journal write: %v", err)
	}
	return saved.Generation
}

// TestCloseRefusesALocalJournalThatIsNotOneChain drives three confirmed
// stops through the public route (real SQLite store, real registry behind
// its loopback client), then damages the stored journal in ways that keep
// the floor root, the entry count and the last entry's stored chain digest:
// an earlier entry's receipt digest, and the journal order of two earlier
// entries. Close refuses each with ErrContinuity before any close reaches
// the registry, which keeps the term open. With the journal repaired the
// close seals the term binding the final floor.
func TestCloseRefusesALocalJournalThatIsNotOneChain(t *testing.T) {
	f := newStopFixture(t, 5*time.Second)
	term, _ := f.owner.Term()
	const stops = 3
	for i := range stops {
		label := fmt.Sprintf("chain-%d", i)
		reply, err := f.selfStop(f.ctx, f.token(localKeys, stopUser(label)), label, nil)
		if err != nil {
			t.Fatal(err)
		}
		if status := reply.stopStatus(t); status.Status != StatusStopped && status.Status != StatusFloorPending {
			t.Fatalf("stop %d = %+v", i, status)
		}
	}
	// Every stop is confirmed before the journal is damaged.
	waitUntil(t, "every confirmation", 30*time.Second, func() bool {
		code, raw := f.status(stopSecret(fmt.Sprintf("chain-%d", stops-1)))
		var status StopStatus
		if code != http.StatusOK || json.Unmarshal(raw, &status) != nil || !status.Confirmed {
			return false
		}
		_, state := f.journal()
		return len(state.Stops) == stops && !state.pending()
	})
	generation, original := f.journal()
	installation := f.owner.cfg.Binding.Installation
	root := authorityfloor.FloorRoot(installation, original.floorEntries())
	final := original.Stops[stops-1].Chain

	for _, tc := range []struct {
		name   string
		tamper func(*journalState)
	}{
		{"receipt digest", func(s *journalState) { s.Stops[0].Receipt = s.Stops[1].Receipt }},
		{"journal order", func(s *journalState) { s.Stops[0], s.Stops[1] = s.Stops[1], s.Stops[0] }},
	} {
		damaged := copyJournal(t, original)
		tc.tamper(&damaged)
		if authorityfloor.FloorRoot(installation, damaged.floorEntries()) != root || damaged.Stops[stops-1].Chain != final || len(damaged.Stops) != stops {
			t.Fatalf("%s: the damage is visible in the root, the count or the stored final chain", tc.name)
		}
		generation = f.saveJournal(generation, damaged)
		mark := f.recorder.Mark()
		if _, err := f.owner.Close(f.ctx); !errors.Is(err, ErrContinuity) {
			t.Fatalf("%s: close = %v, want %v", tc.name, err, ErrContinuity)
		}
		for _, event := range f.recorder.Since(mark) {
			if event.Source == publication.SourceFloor && event.Kind == authorityfloor.KindClose {
				t.Fatalf("%s: a close reached the registry: %+v", tc.name, event)
			}
		}
		state, err := f.floor.ReadCurrent(f.ctx, installation)
		if err != nil {
			t.Fatal(err)
		}
		if state.Current.Term != term.Term || state.Current.Status != authorityfloor.StatusOpen || len(state.Entries) != stops {
			t.Fatalf("%s: registry term %+v with %d entries after the refusal", tc.name, state.Current, len(state.Entries))
		}
	}

	f.saveJournal(generation, original)
	closed, err := f.owner.Close(f.ctx)
	if err != nil {
		t.Fatalf("close over the repaired journal: %v", err)
	}
	if closed.Status != authorityfloor.StatusClosed || closed.Term != term.Term || closed.Sequence != stops ||
		closed.Chain != final || closed.Root != root || closed.Entries != stops {
		t.Fatalf("close receipt %+v", closed)
	}
	state, err := f.floor.ReadCurrent(f.ctx, installation)
	if err != nil {
		t.Fatal(err)
	}
	if state.Current != closed {
		t.Fatalf("registry term %+v, want the close %+v", state.Current, closed)
	}
}

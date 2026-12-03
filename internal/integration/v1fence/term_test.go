package v1fence_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authorityfloor"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/server/owner"
)

type health struct {
	Status  string `json:"status"`
	Serving bool   `json:"serving"`
	Phase   string `json:"phase"`
	Term    uint64 `json:"term"`
}

func readHealth(t *testing.T, c *conn) health {
	t.Helper()
	status, raw := c.get(owner.HealthPath)
	if status != http.StatusOK {
		t.Fatalf("health HTTP %d %s", status, raw)
	}
	var out health
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func readFloor(t *testing.T, floor *registryProcess) authorityfloor.State {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	state, err := floor.client(t, nil).ReadCurrent(ctx, installation)
	if err != nil {
		t.Fatalf("registry read: %v", err)
	}
	return state
}

func eventIndex(events []publication.Event, match func(publication.Event) bool) int {
	for i, event := range events {
		if match(event) {
			return i
		}
	}
	return -1
}

// TestF1Term: the owner admits no dispatch until its external term open is
// durable; the open is idempotent; a close binds the final sequence, the
// chain digest over every floor entry, the floor root and the entry count;
// foreign, rollback and skipped floor updates are refused by the registry.
func TestF1Term(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e engine) {
		ev := newEvidence(t, "F1-term", e.name)
		recorder := &publication.Recorder{}
		floor := startRegistry(t, installation, e.storeDir())
		h := newHost(t, e, floor, recorder, hostOptions{floorTimeout: 10 * time.Second})
		calls := &journal{}
		ev.attach(recorder, calls)
		c := h.conn(calls)
		reader := h.issue(readerUser)

		// Before any term: health answers, dispatch is refused on the wire.
		before := readHealth(t, c)
		if before.Serving || before.Phase != string(publication.PhaseNew) || before.Term != 0 {
			t.Fatalf("health before start = %+v", before)
		}
		h.renew()
		refusedCall(t, c.call(reader, "reader", "bead.ready", map[string]any{"limit": 10}, map[string]any{"project": project}), http.StatusServiceUnavailable, "lease_not_held")
		if state := readFloor(t, floor); state.Current.Term != 0 || len(state.Entries) != 0 {
			t.Fatalf("registry before start = %+v", state.Current)
		}

		// Hold the registry (SIGSTOP) while the owner starts: dispatch stays
		// refused until the open is durable and recorded locally.
		floor.pause(t)
		started := make(chan error, 1)
		var term authorityfloor.TermReceipt
		go func() {
			var err error
			term, err = h.owner.Start(context.Background())
			started <- err
		}()
		time.Sleep(300 * time.Millisecond)
		during := c.call(reader, "reader", "bead.ready", map[string]any{"limit": 10}, map[string]any{"project": project})
		refusedCall(t, during, http.StatusServiceUnavailable, "lease_not_held")
		if hp := readHealth(t, c); hp.Serving {
			t.Fatalf("serving while the registry open is pending: %+v", hp)
		}
		floor.resume(t)
		if err := <-started; err != nil {
			t.Fatalf("owner start after registry resume: %v", err)
		}
		state := readFloor(t, floor)
		if term.Term != 1 || state.Current.Term != 1 || state.Current.Status != authorityfloor.StatusOpen || state.Current.Owner != "owner-a" || state.Current.Signature != term.Signature {
			t.Fatalf("durable open: receipt=%+v registry=%+v", term, state.Current)
		}
		h.renew()
		ready := c.call(reader, "reader", "bead.ready", map[string]any{"limit": 10}, map[string]any{"project": project})
		if ready.Status != http.StatusOK || ready.Reply.Error != nil {
			t.Fatalf("dispatch after durable open: %s", describe(ready))
		}
		events := recorder.Events()
		opened := eventIndex(events, func(e publication.Event) bool {
			return e.Source == owner.SourceOwner && e.Kind == owner.EventTermOpen && e.Error == ""
		})
		fenceOpen := eventIndex(events, func(e publication.Event) bool { return e.Kind == publication.EventTermOpened })
		firstDispatch := -1
		for i := len(events) - 1; i >= 0; i-- {
			if events[i].Kind == owner.EventDispatch {
				firstDispatch = i
			}
		}
		if opened < 0 || fenceOpen < 0 || firstDispatch < 0 || !(opened < fenceOpen && fenceOpen < firstDispatch) {
			t.Fatalf("order registry open=%d fence open=%d first admitted dispatch=%d", opened, fenceOpen, firstDispatch)
		}
		// Start classifies the owner journal's checkpoint key against the
		// store's installed edge-property epoch before it opens the term.
		ownership := eventIndex(events, func(e publication.Event) bool {
			return e.Source == owner.SourceOwner && e.Kind == owner.EventCheckpointOwnership
		})
		if ownership < 0 || ownership > opened || events[ownership].Method == owner.OwnershipRefused {
			t.Fatalf("checkpoint ownership classification index=%d (registry open %d)", ownership, opened)
		}
		ev.write("checkpoint-ownership", events[ownership])

		// Idempotent open: the identical operation replays the same signed
		// receipt; any other open while the term is open is refused.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		direct := floor.client(t, nil)
		replay, err := direct.OpenTerm(ctx, authorityfloor.OpenRequest{OperationID: term.Operation, Installation: installation, Lineage: term.Lineage, Incarnation: term.Incarnation, Owner: term.Owner, Predecessor: 0})
		if err != nil || replay != term {
			t.Fatalf("open replay = %+v, %v; want %+v", replay, err, term)
		}
		if _, err := direct.OpenTerm(ctx, authorityfloor.OpenRequest{OperationID: "open:second-attempt", Installation: installation, Lineage: term.Lineage, Incarnation: term.Incarnation, Owner: "owner-x", Predecessor: 1}); !errors.Is(err, authorityfloor.ErrTermOpen) {
			t.Fatalf("second open while open: %v", err)
		}

		// One real stop through the public route advances the floor.
		victim := h.issue(worker("f1-victim"))
		h.renew()
		stop := c.call(victim, "f1-victim", owner.StopMethod, map[string]any{"statusSecret": secret("f1-victim")}, map[string]any{"idempotencyKey": idem("f1-stop")})
		ack := decodeResult[owner.StopStatus](t, stop)
		if ack.Status != owner.StatusStopped || !ack.Confirmed || ack.Term != 1 || ack.Sequence != 1 {
			t.Fatalf("stop ack = %+v", ack)
		}
		state = readFloor(t, floor)
		if len(state.Entries) != 1 || state.Entries[0].StopID != ack.StopID || state.Current.Sequence != 1 || state.Current.Chain != ack.Chain {
			t.Fatalf("floor after stop = %+v", state)
		}
		entry := state.Entries[0]

		// Foreign, rollback and skipped floor updates are refused.
		foreign := entry
		foreign.Sequence = 2
		foreign.Previous = entry.Chain
		foreign.Key = "credential:foreign"
		foreign.StopID = "stop:foreign"
		foreign.Chain = authorityfloor.ChainDigest(installation, foreign)
		if _, err := direct.AppendStop(ctx, authorityfloor.AppendRequest{OperationID: "append:foreign-owner", Installation: installation, Owner: "owner-x", Entry: foreign}); !errors.Is(err, authorityfloor.ErrForeign) {
			t.Fatalf("foreign owner append: %v", err)
		}
		wrongTerm := foreign
		wrongTerm.Term = 7
		wrongTerm.Chain = authorityfloor.ChainDigest(installation, wrongTerm)
		if _, err := direct.AppendStop(ctx, authorityfloor.AppendRequest{OperationID: "append:foreign-term", Installation: installation, Owner: "owner-a", Entry: wrongTerm}); !errors.Is(err, authorityfloor.ErrForeign) {
			t.Fatalf("foreign term append: %v", err)
		}
		rollback := entry
		rollback.Key = "credential:rollback"
		rollback.Chain = authorityfloor.ChainDigest(installation, rollback)
		if _, err := direct.AppendStop(ctx, authorityfloor.AppendRequest{OperationID: "append:rollback", Installation: installation, Owner: "owner-a", Entry: rollback}); !errors.Is(err, authorityfloor.ErrRollback) {
			t.Fatalf("rollback append: %v", err)
		}
		skipped := foreign
		skipped.Sequence = 3
		skipped.Key = "credential:skipped"
		skipped.Chain = authorityfloor.ChainDigest(installation, skipped)
		if _, err := direct.AppendStop(ctx, authorityfloor.AppendRequest{OperationID: "append:skipped", Installation: installation, Owner: "owner-a", Entry: skipped}); !errors.Is(err, authorityfloor.ErrSkipped) {
			t.Fatalf("skipped append: %v", err)
		}
		if after := readFloor(t, floor); len(after.Entries) != 1 || after.Current.Sequence != 1 || after.Current.Chain != entry.Chain {
			t.Fatalf("refused updates changed the floor: %+v", after.Current)
		}

		// A close that does not bind the exact final floor (here the close of
		// the empty floor) is refused; the owner's clean close binds the
		// sequence, chain, root and entry count of the final floor.
		if _, err := direct.CloseTerm(ctx, authorityfloor.CloseRequest{OperationID: "close:short", Installation: installation, Owner: "owner-a", Term: 1, Sequence: 0, Chain: entry.Previous, Root: authorityfloor.FloorRoot(installation, nil)}); !errors.Is(err, authorityfloor.ErrConflict) {
			t.Fatalf("mismatched close: %v", err)
		}
		closed, err := h.owner.Close(context.Background())
		if err != nil {
			t.Fatalf("owner close: %v", err)
		}
		state = readFloor(t, floor)
		if closed.Status != authorityfloor.StatusClosed || closed.Sequence != 1 || closed.Chain != entry.Chain || closed.Entries != 1 ||
			closed.Root != authorityfloor.FloorRoot(installation, state.Entries) || state.Current.Signature != closed.Signature {
			t.Fatalf("close receipt %+v registry %+v", closed, state.Current)
		}
		refusedCall(t, c.call(reader, "reader", "bead.ready", map[string]any{"limit": 10}, map[string]any{"project": project}), http.StatusServiceUnavailable, "lease_not_held")
		afterFirstClose := floor.snapshot(t)

		// The next owner opens term 2 with the floor carried.
		h.reopen()
		next := h.start()
		if next.Term != 2 || next.Chain != entry.Chain || next.Entries != 1 {
			t.Fatalf("term 2 = %+v", next)
		}
		secondClose, err := h.owner.Close(context.Background())
		if err != nil || secondClose.Term != 2 || secondClose.Status != authorityfloor.StatusClosed {
			t.Fatalf("close term 2: %+v %v", secondClose, err)
		}

		// A rolled-back registry (an older copy of its file, behind the local
		// journal) is a continuity fault: the next owner never serves.
		floor.restoreSnapshot(t, afterFirstClose)
		h.reopen()
		h.renew()
		if _, err := h.owner.Start(context.Background()); !errors.Is(err, owner.ErrContinuity) {
			t.Fatalf("start against a rolled-back registry: %v", err)
		}
		c = h.conn(calls)
		refusedCall(t, c.call(reader, "reader", "bead.ready", map[string]any{"limit": 10}, map[string]any{"project": project}), http.StatusServiceUnavailable, "lease_not_held")
		if hp := readHealth(t, c); hp.Serving || hp.Term != 0 {
			t.Fatalf("owner serves against a rolled-back registry: %+v", hp)
		}
		ev.write("registry-state", readFloor(t, floor))
		ev.write("receipts", map[string]any{"open": term, "replay": replay, "close": closed, "next": next, "secondClose": secondClose, "stop": ack})
		ev.note("registry paused with SIGSTOP during Start; dispatch refused with lease_not_held until the durable open")
	})
}

// TestF2SecondDispatcher: a second owner for the same installation is refused
// by the registry while the first term is open; its refusal is observable on
// the wire and its health still answers. After the first owner closes
// cleanly, the same second owner opens the next term (positive control).
func TestF2SecondDispatcher(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e engine) {
		ev := newEvidence(t, "F2-second-dispatcher", e.name)
		recorder := &publication.Recorder{}
		floor := startRegistry(t, installation, e.storeDir())
		a := newHost(t, e, floor, recorder, hostOptions{owner: "owner-a"})
		first := a.start()
		b := a.secondOwner("owner-b")
		calls := &journal{}
		ev.attach(recorder, calls)
		ca, cb := a.conn(calls), b.conn(calls)
		reader := a.issue(readerUser)

		_, err := b.owner.Start(context.Background())
		if !errors.Is(err, authorityfloor.ErrTermOpen) {
			t.Fatalf("second owner start: %v", err)
		}
		a.renew()
		refusedCall(t, cb.call(reader, "reader", "bead.ready", map[string]any{"limit": 10}, map[string]any{"project": project}), http.StatusServiceUnavailable, "lease_not_held")
		if hb := readHealth(t, cb); hb.Serving || hb.Term != 0 {
			t.Fatalf("second owner health = %+v", hb)
		}
		served := ca.call(reader, "reader", "bead.ready", map[string]any{"limit": 10}, map[string]any{"project": project})
		if served.Status != http.StatusOK || served.Reply.Error != nil {
			t.Fatalf("first owner keeps serving: %s", describe(served))
		}
		state := readFloor(t, floor)
		if state.Current.Term != first.Term || state.Current.Owner != "owner-a" || state.Current.Status != authorityfloor.StatusOpen {
			t.Fatalf("registry after refused second owner = %+v", state.Current)
		}

		if _, err := a.owner.Close(context.Background()); err != nil {
			t.Fatalf("first owner close: %v", err)
		}
		a.renew()
		second, err := b.owner.Start(context.Background())
		if err != nil || second.Term != first.Term+1 || second.Owner != "owner-b" {
			t.Fatalf("second owner after clean close: %+v %v", second, err)
		}
		served = cb.call(reader, "reader", "bead.ready", map[string]any{"limit": 10}, map[string]any{"project": project})
		if served.Status != http.StatusOK || served.Reply.Error != nil {
			t.Fatalf("second owner serves after its open: %s", describe(served))
		}
		ev.write("registry-state", readFloor(t, floor))
		ev.note("second dispatcher is a second runtime owner instance on the same store and lease (a second OS process would block on the store lease before reaching the registry)")
	})
}

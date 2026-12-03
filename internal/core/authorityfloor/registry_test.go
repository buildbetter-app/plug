package authorityfloor

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestOpenTermIsIdempotentByOperation(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := context.Background()
	request := openRequest(instA, "open-1", 0)

	first := rawOK(t, f.service.Addr(), PathOpen, instA, request)
	second := rawOK(t, f.service.Addr(), PathOpen, instA, request)
	if !bytes.Equal(first, second) {
		t.Fatalf("replayed open is not byte-identical:\n%s\n%s", first, second)
	}
	var receipt TermReceipt
	decodeInto(t, first, &receipt)
	if err := f.signer.Verifier().Term(receipt); err != nil {
		t.Fatalf("open receipt does not verify: %v", err)
	}
	want := TermReceipt{
		Registry: testRegistry, Installation: instA, Lineage: lineageOf(instA), Incarnation: incarnation1, Owner: ownerA,
		Term: 1, Status: StatusOpen, Operation: "open-1", Sequence: 0,
		Chain: Genesis(instA, lineageOf(instA)), Root: FloorRoot(instA, nil), Entries: 0, Signature: receipt.Signature,
	}
	if receipt != want {
		t.Fatalf("open receipt %+v, want %+v", receipt, want)
	}
	// The verifying client replays the same stored receipt.
	if replayed := f.open(request); replayed != receipt {
		t.Fatalf("client replay %+v, want %+v", replayed, receipt)
	}
	// A different operation while the term is open is a second dispatcher.
	_, err := f.client.OpenTerm(ctx, openRequest(instA, "open-2", 0))
	wantErr(t, err, ErrTermOpen)
	_, err = f.client.OpenTerm(ctx, openRequest(instA, "open-3", 1))
	wantErr(t, err, ErrTermOpen)
	// The same operation ID with another request refuses.
	changed := request
	changed.Owner = ownerB
	_, err = f.client.OpenTerm(ctx, changed)
	wantErr(t, err, ErrConflict)
	// The current read embeds exactly the open receipt.
	state := f.read(instA)
	if state.Current != receipt || len(state.Entries) != 0 {
		t.Fatalf("current read %+v, want the open receipt %+v", state, receipt)
	}
}

func TestOpenTermRequiresTheLatestTermAsPredecessor(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := context.Background()
	_, err := f.client.OpenTerm(ctx, openRequest(instA, "open-early", 1))
	wantErr(t, err, ErrConflict)
	if state := f.read(instA); state.Current.Term != 0 || state.Current.Status != "" || len(state.Entries) != 0 {
		t.Fatalf("a refused first open left state %+v", state)
	}
	first := f.open(openRequest(instA, "open-1", 0))
	m := newModel(instA)
	f.closeTerm(m.closeRequest("close-1", ownerA, first.Term, 0))
	for _, predecessor := range []uint64{0, 2, 7} {
		_, err := f.client.OpenTerm(ctx, openRequest(instA, "open-bad", predecessor))
		wantErr(t, err, ErrConflict)
	}
	second := f.open(openRequest(instA, "open-2", 1))
	if second.Term != 2 || second.Status != StatusOpen {
		t.Fatalf("second term %+v", second)
	}
}

func TestOpenTermRefusesAForeignLineage(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := context.Background()
	first := f.open(openRequest(instA, "open-1", 0))
	foreign := openRequest(instA, "open-foreign", 0)
	foreign.Lineage = "lineage-restored-elsewhere"
	_, err := f.client.OpenTerm(ctx, foreign)
	wantErr(t, err, ErrForeign)
	f.closeTerm(newModel(instA).closeRequest("close-1", ownerA, first.Term, 0))
	foreign.Predecessor = 1
	_, err = f.client.OpenTerm(ctx, foreign)
	wantErr(t, err, ErrForeign)
	// Installations are independent: another installation binds its own
	// lineage.
	other := openRequest(instB, "open-b", 0)
	other.Lineage = foreign.Lineage
	if receipt := f.open(other); receipt.Term != 1 || receipt.Chain != Genesis(instB, foreign.Lineage) {
		t.Fatalf("independent installation receipt %+v", receipt)
	}
}

func TestAppendAdvancesTheChainAndRoot(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	term := f.open(openRequest(instA, "open-1", 0))
	m := newModel(instA)
	verifier := f.signer.Verifier()
	for i, key := range []string{"key-1", "key-2", "key-3"} {
		entry := m.next(term.Term, uint64(i+1), key)
		if entry.Previous != m.chain() {
			t.Fatalf("entry %d does not link to the current chain", i+1)
		}
		receipt := f.appendEntry(appendRequest(instA, "append-"+key, ownerA, entry))
		m.add(entry)
		if err := verifier.Append(receipt); err != nil {
			t.Fatalf("append receipt %d does not verify: %v", i+1, err)
		}
		if receipt.Entry != entry || receipt.Root != m.root() || receipt.Operation != "append-"+key || receipt.Owner != ownerA || receipt.Installation != instA {
			t.Fatalf("append receipt %d %+v", i+1, receipt)
		}
	}
	state := f.read(instA)
	if !sameEntries(state.Entries, m.entries) {
		t.Fatalf("floor %+v, want %+v", state.Entries, m.entries)
	}
	current := state.Current
	if current.Term != term.Term || current.Status != StatusOpen || current.Operation != "open-1" || current.Sequence != 3 ||
		current.Chain != m.chain() || current.Root != m.root() || current.Entries != 3 {
		t.Fatalf("current term %+v", current)
	}
	if err := verifier.State(state, lineageOf(instA)); err != nil {
		t.Fatalf("state does not verify from genesis: %v", err)
	}
	if err := verifier.State(state, "another-lineage"); !errors.Is(err, ErrSignature) {
		t.Fatalf("state verified under another lineage: %v", err)
	}
}

func TestAppendRefusesAForeignTermOrOwner(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := context.Background()
	m := newModel(instA)
	_, err := f.client.AppendStop(ctx, appendRequest(instA, "append-none", ownerA, m.next(1, 1, "key-1")))
	wantErr(t, err, ErrForeign)
	term := f.open(openRequest(instA, "open-1", 0))
	_, err = f.client.AppendStop(ctx, appendRequest(instA, "append-owner", ownerB, m.next(term.Term, 1, "key-1")))
	wantErr(t, err, ErrForeign)
	_, err = f.client.AppendStop(ctx, appendRequest(instA, "append-term", ownerA, m.next(term.Term+1, 1, "key-1")))
	wantErr(t, err, ErrForeign)
	f.closeTerm(m.closeRequest("close-1", ownerA, term.Term, 0))
	_, err = f.client.AppendStop(ctx, appendRequest(instA, "append-closed", ownerA, m.next(term.Term, 1, "key-1")))
	wantErr(t, err, ErrForeign)
	if state := f.read(instA); len(state.Entries) != 0 {
		t.Fatalf("a refused append reached the floor: %+v", state.Entries)
	}
}

func TestAppendReplaysIdenticalAndRefusesRollbackAndGaps(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := context.Background()
	term := f.open(openRequest(instA, "open-1", 0))
	m := newModel(instA)
	e1 := m.next(term.Term, 1, "key-1")
	original := rawOK(t, f.service.Addr(), PathAppend, instA, appendRequest(instA, "append-1", ownerA, e1))
	m.add(e1)
	e2 := m.next(term.Term, 2, "key-2")
	f.appendEntry(appendRequest(instA, "append-2", ownerA, e2))
	m.add(e2)

	// Identical content under a new operation ID returns the original
	// signed receipt, byte for byte, including its original operation.
	retry := rawOK(t, f.service.Addr(), PathAppend, instA, appendRequest(instA, "append-1-retry", ownerA, e1))
	if !bytes.Equal(original, retry) {
		t.Fatalf("identical duplicate is not the original receipt:\n%s\n%s", original, retry)
	}
	same := rawOK(t, f.service.Addr(), PathAppend, instA, appendRequest(instA, "append-1", ownerA, e1))
	if !bytes.Equal(original, same) {
		t.Fatalf("operation replay is not byte-identical")
	}
	var want AppendReceipt
	decodeInto(t, original, &want)
	if got := f.appendEntry(appendRequest(instA, "append-1-client", ownerA, e1)); got != want || got.Operation != "append-1" {
		t.Fatalf("client duplicate %+v, want the original %+v", got, want)
	}

	// A used position with different content rolls back.
	rewritten := chained(instA, FloorEntry{Term: term.Term, Sequence: 1, StopID: "stop:key-9", Key: "key-9", Lifetime: "credential",
		Receipt: digestOf("other"), Previous: Genesis(instA, lineageOf(instA))})
	_, err := f.client.AppendStop(ctx, appendRequest(instA, "append-rewrite", ownerA, rewritten))
	wantErr(t, err, ErrRollback)
	changedReceipt := e1
	changedReceipt.Receipt = digestOf("changed")
	_, err = f.client.AppendStop(ctx, appendRequest(instA, "append-changed", ownerA, chained(instA, changedReceipt)))
	wantErr(t, err, ErrRollback)
	// The same operation ID with other content refuses.
	_, err = f.client.AppendStop(ctx, appendRequest(instA, "append-1", ownerA, m.next(term.Term, 3, "key-3")))
	wantErr(t, err, ErrConflict)
	// A gap refuses.
	_, err = f.client.AppendStop(ctx, appendRequest(instA, "append-gap", ownerA, m.next(term.Term, 4, "key-4")))
	wantErr(t, err, ErrSkipped)
	if state := f.read(instA); !sameEntries(state.Entries, m.entries) || state.Current.Sequence != 2 {
		t.Fatalf("refused appends changed the floor: %+v", state)
	}
}

func TestAppendRefusesWrongDigestsAndRepeatedKeys(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := context.Background()
	term := f.open(openRequest(instA, "open-1", 0))
	m := newModel(instA)
	e1 := m.next(term.Term, 1, "key-1")
	f.appendEntry(appendRequest(instA, "append-1", ownerA, e1))
	m.add(e1)

	stale := m.next(term.Term, 2, "key-2")
	stale.Previous = Genesis(instA, lineageOf(instA))
	_, err := f.client.AppendStop(ctx, appendRequest(instA, "append-stale", ownerA, chained(instA, stale)))
	wantErr(t, err, ErrConflict)
	wrongChain := m.next(term.Term, 2, "key-2")
	wrongChain.Chain = strings.Repeat("0", 64)
	_, err = f.client.AppendStop(ctx, appendRequest(instA, "append-chain", ownerA, wrongChain))
	wantErr(t, err, ErrConflict)
	_, err = f.client.AppendStop(ctx, appendRequest(instA, "append-same-key", ownerA, m.next(term.Term, 2, "key-1")))
	wantErr(t, err, ErrConflict)
	sameStop := m.next(term.Term, 2, "key-2")
	sameStop.StopID = e1.StopID
	_, err = f.client.AppendStop(ctx, appendRequest(instA, "append-same-stop", ownerA, chained(instA, sameStop)))
	wantErr(t, err, ErrConflict)

	e2 := m.next(term.Term, 2, "key-2")
	f.appendEntry(appendRequest(instA, "append-2", ownerA, e2))
	m.add(e2)
	f.closeTerm(m.closeRequest("close-1", ownerA, term.Term, 2))
	next := f.open(openRequest(instA, "open-2", term.Term))
	// The keyed floor is monotone across terms: an earlier term's key stays.
	_, err = f.client.AppendStop(ctx, appendRequest(instA, "append-carried-key", ownerA, m.next(next.Term, 1, "key-1")))
	wantErr(t, err, ErrConflict)
}

func TestCloseBindsTheExactFinalFloor(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := context.Background()
	term := f.open(openRequest(instA, "open-1", 0))
	m := newModel(instA)
	for i, key := range []string{"key-1", "key-2"} {
		entry := m.next(term.Term, uint64(i+1), key)
		f.appendEntry(appendRequest(instA, "append-"+key, ownerA, entry))
		m.add(entry)
	}
	base := m.closeRequest("close-1", ownerA, term.Term, 2)
	// Each value the close binds is checked on its own.
	mutations := map[string]func(*CloseRequest){
		"sequence low":     func(r *CloseRequest) { r.Sequence = 1 },
		"sequence high":    func(r *CloseRequest) { r.Sequence = 3 },
		"chain":            func(r *CloseRequest) { r.Chain = m.entries[0].Chain },
		"root":             func(r *CloseRequest) { r.Root = FloorRoot(instA, m.entries[:1]) },
		"entry count low":  func(r *CloseRequest) { r.Entries = 1 },
		"entry count high": func(r *CloseRequest) { r.Entries = 3 },
		"no entry count":   func(r *CloseRequest) { r.Entries = 0 },
		"root and count":   func(r *CloseRequest) { r.Root, r.Entries = FloorRoot(instA, m.entries[:1]), 1 },
	}
	// The close of a caller whose floor differs from the registry's in one
	// entry's content, the journal order or the length (its chain, root and
	// count derived from that floor) is refused too.
	divergent := map[string]func([]FloorEntry) []FloorEntry{
		"missing entry": func(e []FloorEntry) []FloorEntry { return e[:1] },
		"extra entry":   func(e []FloorEntry) []FloorEntry { return append(e, m.next(term.Term, 3, "key-3")) },
		"journal order": func(e []FloorEntry) []FloorEntry { e[0], e[1] = e[1], e[0]; return e },
		"entry field":   func(e []FloorEntry) []FloorEntry { e[1].Lifetime = "session"; return e },
		"entry receipt": func(e []FloorEntry) []FloorEntry { e[0].Receipt = digestOf("other"); return e },
		"no entries":    func([]FloorEntry) []FloorEntry { return nil },
	}
	for name, floor := range divergent {
		mutations["floor with "+name] = func(r *CloseRequest) {
			*r = closeOf(instA, r.OperationID, r.Owner, r.Term, r.Sequence, floor(append([]FloorEntry(nil), m.entries...)))
		}
	}
	// Derived from the registry's own floor, the same derivation is exactly
	// the binding close.
	if derived := closeOf(instA, base.OperationID, ownerA, term.Term, 2, m.entries); derived != base {
		t.Fatalf("the close derived from the floor %+v differs from %+v", derived, base)
	}
	for name, mutate := range mutations {
		request := base
		request.OperationID = "close-" + strings.ReplaceAll(name, " ", "-")
		mutate(&request)
		_, err := f.client.CloseTerm(ctx, request)
		if !errors.Is(err, ErrConflict) {
			t.Fatalf("close with a wrong %s: %v, want %v", name, err, ErrConflict)
		}
	}
	foreignOwner := base
	foreignOwner.OperationID, foreignOwner.Owner = "close-owner", ownerB
	_, err := f.client.CloseTerm(ctx, foreignOwner)
	wantErr(t, err, ErrForeign)
	foreignTerm := base
	foreignTerm.OperationID, foreignTerm.Term = "close-term", term.Term+1
	_, err = f.client.CloseTerm(ctx, foreignTerm)
	wantErr(t, err, ErrForeign)
	if state := f.read(instA); state.Current.Status != StatusOpen {
		t.Fatalf("a refused close sealed the term: %+v", state.Current)
	}

	sealBytes := rawOK(t, f.service.Addr(), PathClose, instA, base)
	var seal TermReceipt
	decodeInto(t, sealBytes, &seal)
	if err := f.signer.Verifier().Term(seal); err != nil {
		t.Fatalf("seal does not verify: %v", err)
	}
	if seal.Status != StatusClosed || seal.Term != term.Term || seal.Sequence != 2 || seal.Chain != m.chain() ||
		seal.Root != m.root() || seal.Entries != 2 || seal.Operation != "close-1" || seal.Owner != ownerA || seal.Lineage != lineageOf(instA) {
		t.Fatalf("seal %+v", seal)
	}
	replayed := rawOK(t, f.service.Addr(), PathClose, instA, base)
	if !bytes.Equal(sealBytes, replayed) {
		t.Fatalf("close replay is not the original seal")
	}
	if got := f.closeTerm(base); got != seal {
		t.Fatalf("client close replay %+v, want %+v", got, seal)
	}
	if state := f.read(instA); state.Current != seal {
		t.Fatalf("current read %+v, want the seal %+v", state.Current, seal)
	}
	again := base
	again.OperationID = "close-again"
	_, err = f.client.CloseTerm(ctx, again)
	wantErr(t, err, ErrForeign)
}

// TestCloseSealsAFloorBeyondTheOldRequestLimit seals a term whose floor
// holds more owner-shaped entries than a close that listed the floor could
// carry within MaxRequestBytes (about 2,535). The entries are appended
// directly on the registry; the close, its replay and the next term's close
// go through the real loopback client. The close request is the same size
// at any floor size.
//
// Every append makes the registry read its whole floor to recompute the
// root, so building the floor costs time quadratic in its size, and the race
// detector slows those reads several fold. With -race the floor is therefore
// 600 entries whose stop ID, key, lifetime and receipt fields are at the
// registry's field limit; listing it exceeds the request limit too.
func TestCloseSealsAFloorBeyondTheOldRequestLimit(t *testing.T) {
	t.Parallel()
	f := newFixtureIn(t, fastDir(t))
	ctx := context.Background()
	term := f.open(openRequest(instA, "open-1", 0))
	m := newModel(instA)
	floor, nextEntry := 3000, m.nextStop
	if raceDetector {
		floor, nextEntry = 600, m.nextWide
	}
	for i := 1; i <= floor; i++ {
		entry := nextEntry(term.Term, uint64(i), fmt.Sprintf("large-%d", i))
		if _, err := f.registry.AppendStop(ctx, appendRequest(instA, fmt.Sprintf("append-%d", i), ownerA, entry)); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
		m.add(entry)
	}
	// Listing this floor alone exceeds the request limit.
	listed, err := json.Marshal(m.entries)
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) <= MaxRequestBytes {
		t.Fatalf("the listed floor is %d bytes, not beyond the %d-byte request limit", len(listed), MaxRequestBytes)
	}
	request := m.closeRequest("close-1", ownerA, term.Term, uint64(floor))
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	if len(body) > 1024 {
		t.Fatalf("the close request is %d bytes", len(body))
	}
	// A close that misses only the last entry is refused at this size too.
	for name, mutate := range map[string]func(*CloseRequest){
		"entry count": func(r *CloseRequest) { r.Entries = floor - 1 },
		"floor": func(r *CloseRequest) {
			*r = closeOf(instA, r.OperationID, ownerA, term.Term, uint64(floor-1), m.entries[:floor-1])
		},
	} {
		short := request
		short.OperationID = "close-short-" + strings.ReplaceAll(name, " ", "-")
		mutate(&short)
		_, err := f.client.CloseTerm(ctx, short)
		wantErr(t, err, ErrConflict)
	}
	seal := f.closeTerm(request)
	if seal.Status != StatusClosed || seal.Term != term.Term || seal.Sequence != uint64(floor) || seal.Chain != m.chain() ||
		seal.Root != m.root() || seal.Entries != floor || seal.Operation != "close-1" || seal.Owner != ownerA {
		t.Fatalf("seal %+v", seal)
	}
	if replay := f.closeTerm(request); replay != seal {
		t.Fatalf("close replay %+v, want %+v", replay, seal)
	}
	again := request
	again.OperationID = "close-again"
	_, err = f.client.CloseTerm(ctx, again)
	wantErr(t, err, ErrForeign)
	// The complete floor reads back, verifies from genesis and matches the
	// seal.
	state := f.read(instA)
	if state.Current != seal || !sameEntries(state.Entries, m.entries) {
		t.Fatalf("current read %+v (%d entries), want the seal %+v", state.Current, len(state.Entries), seal)
	}

	// The next term carries the floor and closes the same way.
	next := f.open(openRequest(instA, "open-2", term.Term))
	if next.Term != 2 || next.Entries != floor || next.Chain != m.chain() || next.Root != m.root() {
		t.Fatalf("second term %+v", next)
	}
	entry := nextEntry(next.Term, 1, "large-next")
	f.appendEntry(appendRequest(instA, "append-next", ownerA, entry))
	m.add(entry)
	second := f.closeTerm(m.closeRequest("close-2", ownerA, next.Term, 1))
	if second.Term != 2 || second.Sequence != 1 || second.Entries != floor+1 || second.Chain != m.chain() || second.Root != m.root() {
		t.Fatalf("second seal %+v", second)
	}
}

func TestANewTermCarriesTheFloor(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	first := f.open(openRequest(instA, "open-1", 0))
	m := newModel(instA)
	for i, key := range []string{"key-1", "key-2"} {
		entry := m.next(first.Term, uint64(i+1), key)
		f.appendEntry(appendRequest(instA, "append-"+key, ownerA, entry))
		m.add(entry)
	}
	firstClose := m.closeRequest("close-1", ownerA, first.Term, 2)
	firstSeal := rawOK(t, f.service.Addr(), PathClose, instA, firstClose)

	request := openRequest(instA, "open-2", first.Term)
	request.Owner, request.Incarnation = ownerB, incarnation2
	second := f.open(request)
	if second.Term != 2 || second.Sequence != 0 || second.Chain != m.chain() || second.Root != m.root() || second.Entries != 2 || second.Owner != ownerB {
		t.Fatalf("second term does not carry the floor: %+v", second)
	}
	e3 := m.next(second.Term, 1, "key-3")
	if e3.Previous != m.entries[1].Chain {
		t.Fatalf("the chain does not continue across terms")
	}
	f.appendEntry(appendRequest(instA, "append-key-3", ownerB, e3))
	m.add(e3)
	state := f.read(instA)
	if !sameEntries(state.Entries, m.entries) || state.Entries[0].Term != 1 || state.Entries[2].Term != 2 {
		t.Fatalf("floor %+v, want %+v", state.Entries, m.entries)
	}
	if state.Current.Term != 2 || state.Current.Sequence != 1 || state.Current.Chain != e3.Chain || state.Current.Entries != 3 {
		t.Fatalf("current %+v", state.Current)
	}
	if err := f.signer.Verifier().State(state, lineageOf(instA)); err != nil {
		t.Fatalf("carried floor does not verify from genesis: %v", err)
	}
	secondSeal := f.closeTerm(m.closeRequest("close-2", ownerB, second.Term, 1))
	if secondSeal.Sequence != 1 || secondSeal.Entries != 3 || secondSeal.Root != m.root() {
		t.Fatalf("second seal %+v", secondSeal)
	}
	// Earlier operations still replay their original results.
	if replay := rawOK(t, f.service.Addr(), PathClose, instA, firstClose); !bytes.Equal(replay, firstSeal) {
		t.Fatalf("first close no longer replays its seal")
	}
	if replay := f.open(openRequest(instA, "open-1", 0)); replay != first {
		t.Fatalf("first open no longer replays its receipt: %+v", replay)
	}
}

func TestRegistryStateIsDurableAcrossReopen(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	term := f.open(openRequest(instA, "open-1", 0))
	m := newModel(instA)
	var appended [][]byte
	for i, key := range []string{"key-1", "key-2"} {
		entry := m.next(term.Term, uint64(i+1), key)
		appended = append(appended, rawOK(t, f.service.Addr(), PathAppend, instA, appendRequest(instA, "append-"+key, ownerA, entry)))
		m.add(entry)
	}
	openBytes := rawOK(t, f.service.Addr(), PathOpen, instA, openRequest(instA, "open-1", 0))
	before := f.read(instA)

	f.restart()
	after := f.read(instA)
	if after.Current != before.Current || !sameEntries(after.Entries, before.Entries) {
		t.Fatalf("state changed across reopen:\n%+v\n%+v", before, after)
	}
	if after.Nonce == before.Nonce {
		t.Fatalf("reads reused a nonce")
	}
	if replay := rawOK(t, f.service.Addr(), PathOpen, instA, openRequest(instA, "open-1", 0)); !bytes.Equal(replay, openBytes) {
		t.Fatalf("open replay changed across reopen")
	}
	for i, key := range []string{"key-1", "key-2"} {
		replay := rawOK(t, f.service.Addr(), PathAppend, instA, appendRequest(instA, "append-"+key, ownerA, m.entries[i]))
		if !bytes.Equal(replay, appended[i]) {
			t.Fatalf("append %d replay changed across reopen", i+1)
		}
	}
	e3 := m.next(term.Term, 3, "key-3")
	f.appendEntry(appendRequest(instA, "append-key-3", ownerA, e3))
	m.add(e3)
	f.closeTerm(m.closeRequest("close-1", ownerA, term.Term, 3))
	f.open(openRequest(instA, "open-2", term.Term))

	f.restart()
	state := f.read(instA)
	if state.Current.Term != 2 || state.Current.Status != StatusOpen || !sameEntries(state.Entries, m.entries) {
		t.Fatalf("state after the second reopen %+v", state)
	}
	if err := f.signer.Verifier().State(state, lineageOf(instA)); err != nil {
		t.Fatalf("reopened state does not verify: %v", err)
	}

	// The registry connection runs with the durable settings.
	ctx := context.Background()
	for pragma, want := range map[string]string{"journal_mode": "wal", "synchronous": "2", "busy_timeout": "5000", "foreign_keys": "1"} {
		var got string
		if err := f.registry.db.QueryRowContext(ctx, "PRAGMA "+pragma).Scan(&got); err != nil || got != want {
			t.Fatalf("PRAGMA %s = %q (%v), want %q", pragma, got, err, want)
		}
	}

	// The file is bound to its registry identity and signing key.
	f.stop()
	other := testSigner("default")
	other.Registry = "another-registry"
	if registry, err := OpenRegistry(ctx, RegistryConfig{Path: f.path, Signer: other}); err == nil {
		_ = registry.Close()
		t.Fatalf("opened the file under another registry identity")
	}
	if registry, err := OpenRegistry(ctx, RegistryConfig{Path: f.path, Signer: testSigner("rotated")}); err == nil {
		_ = registry.Close()
		t.Fatalf("opened the file under another signing key")
	}
}

func TestConcurrentOpensAdmitOneTerm(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := context.Background()
	const racers = 8
	errs := make([]error, racers)
	var wg sync.WaitGroup
	for i := range racers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = f.client.OpenTerm(ctx, openRequest(instA, "open-race-"+string(rune('a'+i)), 0))
		}(i)
	}
	wg.Wait()
	assertOneWinner(t, errs)

	// A second handle on the same file (another process's view) is
	// serialized by the file's write lock.
	second, err := OpenRegistry(ctx, RegistryConfig{Path: f.path, Signer: f.signer})
	if err != nil {
		t.Fatalf("second handle: %v", err)
	}
	defer func() { _ = second.Close() }()
	handles := []API{f.registry, second, f.client, second}
	errs = make([]error, len(handles))
	for i, handle := range handles {
		wg.Add(1)
		go func(i int, handle API) {
			defer wg.Done()
			_, errs[i] = handle.OpenTerm(ctx, openRequest(instB, "open-b-"+string(rune('a'+i)), 0))
		}(i, handle)
	}
	wg.Wait()
	assertOneWinner(t, errs)
	if state := f.read(instB); state.Current.Term != 1 || state.Current.Status != StatusOpen {
		t.Fatalf("state after the race %+v", state.Current)
	}
}

func assertOneWinner(t *testing.T, errs []error) {
	t.Helper()
	winners := 0
	for _, err := range errs {
		switch {
		case err == nil:
			winners++
		case errors.Is(err, ErrTermOpen):
		default:
			t.Fatalf("unexpected race result: %v", err)
		}
	}
	if winners != 1 {
		t.Fatalf("%d concurrent opens succeeded, want exactly 1", winners)
	}
}

func TestInstallationsShareOneFileIndependently(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	a, b := newModel(instA), newModel(instB)
	termA := f.open(openRequest(instA, "open", 0))
	termB := f.open(openRequest(instB, "open", 0))
	entryA := a.next(termA.Term, 1, "shared-key")
	entryB := b.next(termB.Term, 1, "shared-key")
	f.appendEntry(appendRequest(instA, "append", ownerA, entryA))
	f.appendEntry(appendRequest(instB, "append", ownerA, entryB))
	a.add(entryA)
	b.add(entryB)
	stateA, stateB := f.read(instA), f.read(instB)
	if !sameEntries(stateA.Entries, a.entries) || !sameEntries(stateB.Entries, b.entries) || stateA.Current.Chain == stateB.Current.Chain {
		t.Fatalf("installations interfere:\n%+v\n%+v", stateA, stateB)
	}
}

func TestRequestsAreValidated(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := context.Background()
	opens := map[string]func(*OpenRequest){
		"operation":   func(r *OpenRequest) { r.OperationID = "" },
		"lineage":     func(r *OpenRequest) { r.Lineage = "" },
		"incarnation": func(r *OpenRequest) { r.Incarnation = "" },
		"owner":       func(r *OpenRequest) { r.Owner = "" },
		"control":     func(r *OpenRequest) { r.Owner = "owner\nb" },
		"long":        func(r *OpenRequest) { r.Owner = strings.Repeat("o", MaxFieldBytes+1) },
		"predecessor": func(r *OpenRequest) { r.Predecessor = 1 << 63 },
	}
	for name, mutate := range opens {
		request := openRequest(instA, "open", 0)
		mutate(&request)
		if _, err := f.client.OpenTerm(ctx, request); !errors.Is(err, ErrInvalid) {
			t.Fatalf("open with a bad %s: %v", name, err)
		}
	}
	term := f.open(openRequest(instA, "open", 0))
	m := newModel(instA)
	appends := map[string]func(*FloorEntry){
		"sequence": func(e *FloorEntry) { e.Sequence = 0 },
		"term":     func(e *FloorEntry) { e.Term = 0 },
		"key":      func(e *FloorEntry) { e.Key = "" },
		"stop":     func(e *FloorEntry) { e.StopID = "" },
		"lifetime": func(e *FloorEntry) { e.Lifetime = "" },
		"receipt":  func(e *FloorEntry) { e.Receipt = "" },
		"previous": func(e *FloorEntry) { e.Previous = "" },
		"chain":    func(e *FloorEntry) { e.Chain = "" },
	}
	for name, mutate := range appends {
		entry := m.next(term.Term, 1, "key-1")
		mutate(&entry)
		if _, err := f.client.AppendStop(ctx, appendRequest(instA, "append", ownerA, entry)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("append with a bad %s: %v", name, err)
		}
	}
	closeBad := m.closeRequest("close", ownerA, term.Term, 0)
	closeBad.Chain = ""
	_, err := f.client.CloseTerm(ctx, closeBad)
	wantErr(t, err, ErrInvalid)
	closeBad = m.closeRequest("close", ownerA, 0, 0)
	_, err = f.client.CloseTerm(ctx, closeBad)
	wantErr(t, err, ErrInvalid)
	closeBad = m.closeRequest("close", ownerA, term.Term, 0)
	closeBad.Entries = -1
	_, err = f.client.CloseTerm(ctx, closeBad)
	wantErr(t, err, ErrInvalid)
	if state := f.read(instA); state.Current.Status != StatusOpen {
		t.Fatalf("an invalid close sealed the term: %+v", state.Current)
	}
	_, err = f.registry.ReadCurrent(ctx, "")
	wantErr(t, err, ErrInvalid)
	_, err = f.registry.ReadCurrentNonce(ctx, instA, "not-hex-at-all-zz")
	wantErr(t, err, ErrInvalid)
	if state, err := f.registry.ReadCurrentNonce(ctx, instA, strings.Repeat("ab", 16)); err != nil || state.Nonce != strings.Repeat("ab", 16) {
		t.Fatalf("challenge read %+v: %v", state, err)
	}

	addr := f.service.Addr()
	key := capability(instA)
	for name, body := range map[string]string{
		"malformed":     `{"installation":`,
		"unknown field": `{"installation":"inst-a","extra":1}`,
		"trailing":      `{"installation":"inst-a"} {}`,
		"too large":     strings.Repeat("a", MaxRequestBytes+1),
	} {
		status, raw := rawPost(t, addr, PathRead, instA, key, []byte(body))
		if status != 400 || string(raw) != `{"error":"invalid"}` {
			t.Fatalf("%s body: status %d %s", name, status, raw)
		}
	}
}

// TestExportedFieldRulesAreTheRegistryRules pins ValidField and
// ValidateEntry to the registry's own refusals: an owner that checks a stop
// with them before its local commit never commits an entry the registry
// must refuse, and refuses nothing the registry would accept.
func TestExportedFieldRulesAreTheRegistryRules(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]bool{
		"credential":                         true,
		strings.Repeat("k", MaxFieldBytes):   true,
		strings.Repeat("k", MaxFieldBytes+1): false,
		"":                                   false,
		"key\n":                              false,
		"life\x01time":                       false,
		"nul\x00":                            false,
		"del\x7f":                            false,
		string([]byte{0xff, 0xfe}):           false,
		"caf\u00e9 \u00b5 non-ASCII text":    true,
	} {
		if got := ValidField(value); got != want {
			t.Errorf("ValidField(%q) = %v, want %v", value, got, want)
		}
	}
	f := newFixture(t)
	ctx := context.Background()
	term := f.open(openRequest(instA, "open", 0))
	m := newModel(instA)
	refused := map[string]func(*FloorEntry){
		"513-byte key":         func(e *FloorEntry) { e.Key = strings.Repeat("k", MaxFieldBytes+1) },
		"key with a newline":   func(e *FloorEntry) { e.Key += "\n" },
		"control in lifetime":  func(e *FloorEntry) { e.Lifetime = "credential\x07" },
		"invalid UTF-8 key":    func(e *FloorEntry) { e.Key = string([]byte{0xc3, 0x28}) },
		"empty stop ID":        func(e *FloorEntry) { e.StopID = "" },
		"zero sequence":        func(e *FloorEntry) { e.Sequence = 0 },
		"oversized prior link": func(e *FloorEntry) { e.Previous = strings.Repeat("p", MaxFieldBytes+1) },
	}
	for name, mutate := range refused {
		entry := m.next(term.Term, 1, "key-1")
		mutate(&entry)
		entry = chained(instA, entry)
		if err := ValidateEntry(entry); !errors.Is(err, ErrInvalid) {
			t.Fatalf("ValidateEntry accepted an entry with a %s: %v", name, err)
		}
		if _, err := f.registry.AppendStop(ctx, appendRequest(instA, "append-"+name, ownerA, entry)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("the registry did not refuse an entry with a %s as invalid: %v", name, err)
		}
	}
	// The boundary entry passes both and is appended.
	edge := m.next(term.Term, 1, strings.Repeat("k", MaxFieldBytes))
	edge.StopID = "stop:edge"
	edge = chained(instA, edge)
	if err := ValidateEntry(edge); err != nil {
		t.Fatalf("ValidateEntry refused a %d-byte key: %v", MaxFieldBytes, err)
	}
	if _, err := f.registry.AppendStop(ctx, appendRequest(instA, "append-edge", ownerA, edge)); err != nil {
		t.Fatalf("the registry refused a %d-byte key: %v", MaxFieldBytes, err)
	}
}

func TestRegistryFileStaysOutsidePlugStores(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	signer := testSigner("default")
	dir := t.TempDir()
	open := func(path string, storeDirs ...string) error {
		registry, err := OpenRegistry(ctx, RegistryConfig{Path: path, Signer: signer, StoreDirs: storeDirs})
		if err == nil {
			_ = registry.Close()
		}
		return err
	}
	if err := open(filepath.Join(dir, "work", ".plug", "registry", "floor.db")); !errors.Is(err, errInsideStore) {
		t.Fatalf("registry inside .plug: %v", err)
	}
	withStore := filepath.Join(dir, "with-store")
	if err := os.MkdirAll(withStore, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(withStore, "plug.db"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := open(filepath.Join(withStore, "floor.db")); !errors.Is(err, errInsideStore) {
		t.Fatalf("registry next to a store file: %v", err)
	}
	withLocks := filepath.Join(dir, "with-locks")
	if err := os.MkdirAll(filepath.Join(withLocks, "ledger.sqlite.plug-locks"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := open(filepath.Join(withLocks, "floor.db")); !errors.Is(err, errInsideStore) {
		t.Fatalf("registry next to a store lock directory: %v", err)
	}
	store := filepath.Join(dir, "store")
	if err := open(filepath.Join(store, "nested", "floor.db"), store); !errors.Is(err, errInsideStore) {
		t.Fatalf("registry inside a declared store directory: %v", err)
	}
	if _, err := os.Stat(filepath.Join(store, "nested")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused open created directories inside the store: %v", err)
	}
	if err := open(filepath.Join(dir, "elsewhere", "plug.db")); !errors.Is(err, errInsideStore) {
		t.Fatalf("registry named like a store file: %v", err)
	}

	path := filepath.Join(dir, "registry", "floor.db")
	if err := open(path, store); err != nil {
		t.Fatalf("open a fresh registry: %v", err)
	}
	if info, err := os.Stat(filepath.Dir(path)); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("registry directory mode %v: %v", info.Mode(), err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("registry file mode %v: %v", info.Mode(), err)
	}

	shared := filepath.Join(dir, "shared")
	if err := os.MkdirAll(shared, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o770); err != nil {
		t.Fatal(err)
	}
	if err := open(filepath.Join(shared, "floor.db")); err == nil {
		t.Fatalf("opened a registry in a group-writable directory")
	}
	loose := filepath.Join(dir, "loose")
	if err := os.MkdirAll(loose, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(loose, "floor.db"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(loose, "floor.db"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := open(filepath.Join(loose, "floor.db")); err == nil {
		t.Fatalf("opened a registry file readable by others")
	}

	foreign := filepath.Join(dir, "foreign", "other.db")
	if err := os.MkdirAll(filepath.Dir(foreign), 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", foreign)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE unrelated(id INTEGER)`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(foreign, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := open(foreign); !errors.Is(err, errForeignFile) {
		t.Fatalf("opened an unrelated database: %v", err)
	}
	// The refused file is unchanged: still in its original journal mode.
	db, err = sql.Open("sqlite", foreign)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var mode string
	if err := db.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil || mode != "delete" {
		t.Fatalf("the refused file's journal mode is %q: %v", mode, err)
	}
}

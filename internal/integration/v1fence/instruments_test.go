package v1fence_test

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/server/owner"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

// TestInstrumentControls proves every TEST-ONLY instrument the F6
// release-controls cell relies on, each with a positive and a negative
// control, through the public HTTP JSON-RPC transport wherever a request is
// involved, before any cell trusts it:
//
//   - store begin events (both engines): a read shows read_begin and no
//     write_begin; a write shows write_begin; each begin precedes its open
//     with the same request and connection attribution.
//   - SQLite lock probe: an idle window and a bead.ready window count zero
//     publication-lock and head-lock opens; a lease renewal window counts at
//     least one publication-lock open; a bead.create window counts at least
//     one of each.
//   - PostgreSQL exact transaction-ID boundary: an idle window (with the
//     probe's own repeated queries) and a bead.ready window stay
//     unassigned; a transaction calling pg_current_xact_id() on a separate
//     direct connection is detected and receives exactly the marked ID; a
//     bead.create window is detected.
//   - PostgreSQL fault proxy: a COMMIT cut makes bead.create answer the
//     typed unknown outcome (-32016 busy, outcome unknown, idempotency key)
//     after the owner latched admission, drained the store's Head and
//     reopened admission (indeterminate_resolved resolved; the retry hint),
//     with exactly one recorded cut, the cut write transaction aborted
//     before the resolution began and the drain's own transaction rolled
//     back, nothing committed (direct readback), and a retry with the same
//     key commits once; a COMMIT acknowledgement drop commits (a committed
//     transaction ID, direct readback), the writer resolves its own durable
//     receipt, and a retry replays it; a COMMIT hold keeps the writer's
//     transaction in progress and holding Head (the meta row's xmax) while
//     the caller waits, and releasing it aborts that transaction: the
//     caller gets the same resolved unknown outcome, nothing committed, and
//     a retry, which the disarmed proxy does not hold, commits once.
//   - SQLite SIMULATED indeterminate commit: the same resolved typed unknown
//     outcome, one fault_injected trace event attributed to the request, no
//     publication-lock open (no BEGIN IMMEDIATE) and no engine write during
//     the request and its resolution, nothing committed, a retry commits
//     once; the exact-surface check accepts the wrapper and rejects a
//     wrapper that hides optional interfaces.
func TestInstrumentControls(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e engine) {
		ev := newEvidence(t, "F6-instrument-controls", e.name)
		recorder := &publication.Recorder{}
		floor := startRegistry(t, installation, e.storeDir())
		opts := hostOptions{}
		var proxy *pgProxy
		if e.name == "postgres" {
			// Created before the host so its cleanup runs after the host
			// closes its store.
			proxy = newPGProxy(t, pgProxyTarget(t, e))
			opts.pgProxy = proxy
			ev.attachValue("proxy", func() any { return proxy.stats() })
		}
		h := newHost(t, e, floor, recorder, opts)
		h.start()
		calls := &journal{}
		ev.attach(recorder, calls)
		c := h.conn(calls)
		reader := h.issue(readerUser)
		creator := h.issue(worker("f6i-creator"))
		createBead(t, h, c, creator, "creator", "f6 instrument seed")

		ev.write("begin-events", beginEventControls(t, h, recorder, c, reader, creator))
		switch e.name {
		case "sqlite":
			probe := newLockProbe(t, h.e.dsn)
			ev.write("lock-probe", lockProbeControls(t, h, recorder, c, reader, creator, probe))
			ev.write("simulated-surface", simulatedSurfaceControls(t))
			ev.write("simulated-indeterminate-commit", simulatedCommitControls(t, h, recorder, c, probe))
			ev.note("lock probe: inotify IN_OPEN on %s.plug-locks/{sha256(publication),sha256(head)} and a marker directory on one descriptor; counts are exact for zero", "<store path>")
			ev.note("simulated indeterminate commit: %s", simulatedCommitLabel)
		case "postgres":
			ev.write("xid-boundary", xidBoundaryControls(t, h, recorder, c, reader, creator))
			ev.write("proxy-commit-cut", proxyCommitCutControls(t, h, recorder, c, proxy))
			ev.write("proxy-commit-ack-drop", proxyAckDropControls(t, h, recorder, c, proxy))
			ev.write("proxy-commit-hold", proxyCommitHoldControls(t, h, recorder, c, proxy))
			ev.note("transaction-ID boundary: first unassigned ID from pg_snapshot_xmax(pg_current_snapshot()) stepped while pg_xact_status answers; unassigned while pg_xact_status raises SQLSTATE 22023; autovacuum off")
			ev.note("host store through the TEST-ONLY pgProxy; engine probe and readback handles direct")
			ev.note("commit cut: a committed transaction ID during the cut request is the driver's autocommit lock-placeholder insert (postgres Store.ensureLockKeys, no graph state); the cut write transaction aborted")
			ev.note("resolution boundary: the TEST-ONLY owner Hooks.Resolving takes a transaction-ID mark when the owner's resolution begins; IDs from it on are the drain's (its Head row lock), which rolls back")
			ev.note("commit hold: the TEST-ONLY pgProxy holds one COMMIT unforwarded; the head locker is the xmax of plug_postgres.meta read on the probe's direct connection")
		}
	})
}

// hasKey reports whether keys contains key.
func hasKey(keys []publication.Key, key publication.Key) bool {
	for _, k := range keys {
		if k == key {
			return true
		}
	}
	return false
}

// frameOf returns the fence stage event of the one RPC response staged after
// mark for key, after waiting for that frame's write_end, so every
// server-side event of the request is recorded before it returns.
func frameOf(t *testing.T, recorder *publication.Recorder, mark uint64, key publication.Key) publication.Event {
	t.Helper()
	var stage publication.Event
	found := 0
	for _, event := range recorder.Since(mark) {
		if event.Source == publication.SourceFence && event.Kind == publication.EventStage && event.Route == owner.RouteRPC && hasKey(event.Keys, key) {
			stage = event
			found++
		}
	}
	if found != 1 {
		t.Fatalf("want exactly one staged RPC frame for the credential after the mark, found %d", found)
	}
	waitTrace(t, recorder, writeEnd(publication.FrameInfo{Stream: stage.Stream, Sequence: stage.Sequence}))
	return stage
}

// storeEventsOf returns the store events attributed to request.
func storeEventsOf(events []publication.Event, request string) []publication.Event {
	var out []publication.Event
	for _, event := range events {
		if event.Source == publication.SourceStore && event.Stream == request {
			out = append(out, event)
		}
	}
	return out
}

// pairedBegins checks that every begin of kind begin is followed by its own
// open of kind open (in order, same request and connection as the frame),
// that every open was preceded by a begin, and returns the number of pairs.
func pairedBegins(t *testing.T, label string, events []publication.Event, stage publication.Event, begin, open string) int {
	t.Helper()
	pending, pairs := 0, 0
	for _, event := range events {
		switch event.Kind {
		case begin:
			if event.Stream != stage.Stream || event.Connection != stage.Connection {
				t.Errorf("%s: %s attributed to request %q connection %q, want %q %q", label, begin, event.Stream, event.Connection, stage.Stream, stage.Connection)
			}
			pending++
		case open:
			if pending == 0 {
				t.Errorf("%s: %s (seq %d) without a preceding %s", label, open, event.Seq, begin)
				continue
			}
			pending--
			pairs++
		}
	}
	if pending != 0 {
		t.Errorf("%s: %d %s events without their %s", label, pending, begin, open)
	}
	return pairs
}

func countKind(events []publication.Event, kind string) int {
	n := 0
	for _, event := range events {
		if event.Kind == kind {
			n++
		}
	}
	return n
}

// beginControl is the evidence of one begin-event control.
type beginControl struct {
	Case        string              `json:"case"`
	Request     string              `json:"request"`
	Connection  string              `json:"connection"`
	Pairs       int                 `json:"pairs"`
	StoreEvents []publication.Event `json:"storeEvents"`
}

func beginEventControls(t *testing.T, h *host, recorder *publication.Recorder, c *conn, reader, creator string) []beginControl {
	t.Helper()
	var out []beginControl

	// A read: read_begin precedes each read_open; no write transaction
	// starts (negative control for write_begin).
	h.renew()
	mark := recorder.Mark()
	read := c.call(reader, "reader", "bead.ready", map[string]any{"limit": 50}, map[string]any{"project": project})
	if read.Status != http.StatusOK || read.Reply.Error != nil {
		t.Fatalf("begin events: read: %s", describe(read))
	}
	stage := frameOf(t, recorder, mark, publication.CredentialKey(reader))
	events := storeEventsOf(recorder.Since(mark), stage.Stream)
	pairs := pairedBegins(t, "read", events, stage, storeReadBegin, storeRead)
	if pairs == 0 {
		t.Errorf("begin events: the read shows no read_begin")
	}
	if n := countKind(events, storeWriteBegin); n != 0 {
		t.Errorf("begin events: the read shows %d write_begin events", n)
	}
	out = append(out, beginControl{Case: "bead.ready", Request: stage.Stream, Connection: stage.Connection, Pairs: pairs, StoreEvents: events})

	// A write: write_begin precedes each write_open.
	h.renew()
	mark = recorder.Mark()
	write := c.call(creator, "creator", "bead.create", map[string]any{"type": "issue", "fields": map[string]any{"title": "f6 begin events"}},
		map[string]any{"project": project, "idempotencyKey": idem("f6i-begin-write"), "return": "full"})
	if write.Status != http.StatusOK || write.Reply.Error != nil {
		t.Fatalf("begin events: write: %s", describe(write))
	}
	stage = frameOf(t, recorder, mark, publication.CredentialKey(creator))
	events = storeEventsOf(recorder.Since(mark), stage.Stream)
	pairs = pairedBegins(t, "write", events, stage, storeWriteBegin, storeWriteOpen)
	if pairs == 0 {
		t.Errorf("begin events: the write shows no write_begin")
	}
	out = append(out, beginControl{Case: "bead.create", Request: stage.Stream, Connection: stage.Connection, Pairs: pairs, StoreEvents: events})
	return out
}

// lockControl is the evidence of one lock-probe control.
type lockControl struct {
	Case    string    `json:"case"`
	Opens   lockOpens `json:"opens"`
	Request string    `json:"request,omitempty"`
}

func lockProbeControls(t *testing.T, h *host, recorder *publication.Recorder, c *conn, reader, creator string, probe *lockProbe) []lockControl {
	t.Helper()
	var out []lockControl

	// Negative: an idle window.
	probe.mark("idle-start")
	time.Sleep(200 * time.Millisecond)
	probe.mark("idle-end")
	idle := probe.count("idle-start", "idle-end")
	if idle.Publication != 0 || idle.Head != 0 {
		t.Errorf("lock probe: idle window counted %+v", idle)
	}
	out = append(out, lockControl{Case: "idle", Opens: idle})

	// Positive: a lease renewal takes the publication gate.
	probe.mark("renew-start")
	h.renew()
	probe.mark("renew-end")
	renew := probe.count("renew-start", "renew-end")
	if renew.Publication < 1 {
		t.Errorf("lock probe: a lease renewal counted %+v, want at least one publication-lock open", renew)
	}
	out = append(out, lockControl{Case: "lease-renewal", Opens: renew})

	// Negative: a bead.ready read through the public transport.
	h.renew()
	probe.mark("read-start")
	mark := recorder.Mark()
	read := c.call(reader, "reader", "bead.ready", map[string]any{"limit": 50}, map[string]any{"project": project})
	if read.Status != http.StatusOK || read.Reply.Error != nil {
		t.Fatalf("lock probe: read: %s", describe(read))
	}
	stage := frameOf(t, recorder, mark, publication.CredentialKey(reader))
	probe.mark("read-end")
	readOpens := probe.count("read-start", "read-end")
	if readOpens.Publication != 0 || readOpens.Head != 0 {
		t.Errorf("lock probe: a bead.ready window counted %+v", readOpens)
	}
	out = append(out, lockControl{Case: "bead.ready", Opens: readOpens, Request: stage.Stream})

	// Positive: a bead.create write takes the head lock and the publication
	// gate (its BEGIN IMMEDIATE).
	h.renew()
	probe.mark("write-start")
	mark = recorder.Mark()
	write := c.call(creator, "creator", "bead.create", map[string]any{"type": "issue", "fields": map[string]any{"title": "f6 lock probe write"}},
		map[string]any{"project": project, "idempotencyKey": idem("f6i-lock-write"), "return": "full"})
	if write.Status != http.StatusOK || write.Reply.Error != nil {
		t.Fatalf("lock probe: write: %s", describe(write))
	}
	stage = frameOf(t, recorder, mark, publication.CredentialKey(creator))
	probe.mark("write-end")
	writeOpens := probe.count("write-start", "write-end")
	if writeOpens.Publication < 1 || writeOpens.Head < 1 {
		t.Errorf("lock probe: a bead.create window counted %+v, want at least one publication-lock and one head-lock open", writeOpens)
	}
	out = append(out, lockControl{Case: "bead.create", Opens: writeOpens, Request: stage.Stream})
	return out
}

// xidControl is the evidence of one transaction-ID boundary control.
type xidControl struct {
	Case       string `json:"case"`
	Mark       uint64 `json:"mark"`
	Unassigned bool   `json:"unassignedAfter"`
	Assigned   uint64 `json:"assignedXid,omitempty"`
	NextMark   uint64 `json:"nextMark,omitempty"`
	Request    string `json:"request,omitempty"`
}

func xidBoundaryControls(t *testing.T, h *host, recorder *publication.Recorder, c *conn, reader, creator string) []xidControl {
	t.Helper()
	p := h.probe
	var out []xidControl

	// Negative: an idle window. The probe's own repeated queries assign no
	// transaction ID: the boundary holds and a new mark returns the same N.
	n := p.xidMark(t)
	for i := 0; i < 5; i++ {
		time.Sleep(40 * time.Millisecond)
		if !p.xidUnassigned(t, n) {
			t.Fatalf("xid boundary: %d was assigned in an idle window", n)
		}
	}
	idle := xidControl{Case: "idle", Mark: n, NextMark: p.xidMark(t)}
	idle.Unassigned = p.xidUnassigned(t, n)
	if !idle.Unassigned || idle.NextMark != n {
		t.Errorf("xid boundary: idle window %+v", idle)
	}
	out = append(out, idle)

	// Positive: a separate direct connection assigns an ID with
	// pg_current_xact_id(); it receives exactly the marked first unassigned
	// ID.
	n = p.xidMark(t)
	assigned := xidControl{Case: "pg_current_xact_id", Mark: n, Assigned: p.assignXIDControl(t)}
	assigned.Unassigned = p.xidUnassigned(t, n)
	if assigned.Unassigned {
		t.Errorf("xid boundary: the pg_current_xact_id() transaction was not detected: %+v", assigned)
	}
	if assigned.Assigned != n {
		t.Errorf("xid boundary: the control transaction received %d, want the marked first unassigned ID %d", assigned.Assigned, n)
	}
	out = append(out, assigned)

	// Negative: a bead.ready read through the public transport.
	h.renew()
	n = p.xidMark(t)
	mark := recorder.Mark()
	read := c.call(reader, "reader", "bead.ready", map[string]any{"limit": 50}, map[string]any{"project": project})
	if read.Status != http.StatusOK || read.Reply.Error != nil {
		t.Fatalf("xid boundary: read: %s", describe(read))
	}
	stage := frameOf(t, recorder, mark, publication.CredentialKey(reader))
	readControl := xidControl{Case: "bead.ready", Mark: n, Request: stage.Stream}
	readControl.Unassigned = p.xidUnassigned(t, n)
	if !readControl.Unassigned {
		t.Errorf("xid boundary: a bead.ready window assigned a transaction ID: %+v", readControl)
	}
	out = append(out, readControl)

	// Positive: a bead.create write through the public transport.
	h.renew()
	n = p.xidMark(t)
	mark = recorder.Mark()
	write := c.call(creator, "creator", "bead.create", map[string]any{"type": "issue", "fields": map[string]any{"title": "f6 xid write"}},
		map[string]any{"project": project, "idempotencyKey": idem("f6i-xid-write"), "return": "full"})
	if write.Status != http.StatusOK || write.Reply.Error != nil {
		t.Fatalf("xid boundary: write: %s", describe(write))
	}
	stage = frameOf(t, recorder, mark, publication.CredentialKey(creator))
	writeControl := xidControl{Case: "bead.create", Mark: n, Request: stage.Stream}
	writeControl.Unassigned = p.xidUnassigned(t, n)
	if writeControl.Unassigned {
		t.Errorf("xid boundary: a bead.create window was not detected: %+v", writeControl)
	}
	out = append(out, writeControl)
	return out
}

// directStore opens an independent store handle on the engine's direct DSN
// (never through a pgProxy, never the host's handle) for labelled readback.
func directStore(t *testing.T, e engine) driver.Store {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	store, err := e.open(ctx)
	if err != nil {
		t.Fatalf("open the direct readback store: %s", redactDSN(err.Error()))
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// readback is one direct observation: the head and whether a durable
// receipt exists for (principal, method, idempotency key), in one snapshot.
type readback struct {
	Head    uint64 `json:"head"`
	Receipt bool   `json:"receipt"`
}

func directReadback(t *testing.T, store driver.Store, by model.PrincipalRef, method, key string) readback {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	principal, err := driver.PrincipalKey(by)
	if err != nil {
		t.Fatal(err)
	}
	record, err := reader.IdempotencyByKey(ctx, principal, "", method, key)
	if err != nil {
		t.Fatal(err)
	}
	head, err := reader.Snapshot().At.Uint64()
	if err != nil {
		t.Fatal(err)
	}
	return readback{Head: head, Receipt: record != nil}
}

func directBeadExists(t *testing.T, store driver.Store, id string) bool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	records, err := reader.Get(ctx, []model.Ref{ref(id)})
	return err == nil && len(records) == 1 && len(records[0].Body) != 0
}

// The owner's hints of the typed unknown-outcome answer (owner release.go):
// unknownRetryHint when the owner's resolution reopened admission before it
// answered, unknownLatchedHint while admission is still latched.
const (
	unknownRetryHint   = "commit outcome unknown; retry the same request and idempotency key"
	unknownLatchedHint = "commit outcome unknown; owner admission is latched pending reconciliation; retry the same request and idempotency key after recovery"
)

// unknownOutcome asserts the owner's typed answer to an unresolved
// indeterminate commit: a control response (HTTP 503, JSON-RPC error
// -32016, data.code busy, retryable, data.details.outcome unknown and the
// request's idempotency key, no result) instead of the buffered response,
// with exactly hint.
func unknownOutcome(t *testing.T, call wireCall, key, hint string) {
	t.Helper()
	if call.Status != http.StatusServiceUnavailable || call.Reply.Error == nil || len(call.Reply.Result) != 0 {
		t.Fatalf("want the typed unknown-outcome control response, got %s", describe(call))
	}
	details := call.Reply.Error.Data.Details
	if call.Reply.Error.Code != -32016 || call.Reply.code() != "busy" || !call.Reply.Error.Data.Retryable ||
		details["outcome"] != "unknown" || details["idempotencyKey"] != key || call.Reply.Error.Data.Hint != hint {
		t.Fatalf("want retryable -32016 busy outcome unknown with idempotency key %s and hint %q, got %s", key, hint, describe(call))
	}
}

// resolvedRequest waits for the owner's resolution of the unresolved
// commit with idempotency key key reported after mark, and returns its
// indeterminate_latched and indeterminate_resolved events. It requires the
// resolution's outcome and that the request staged no frame: none of its
// buffered response reached the fence or the socket. For a resolved outcome
// the commit's own latch raised the fence's latch (EventLatched before
// indeterminate_latched) and the fence reported exactly one recovery
// between the two owner events.
func resolvedRequest(t *testing.T, recorder *publication.Recorder, mark uint64, key, outcome string) (publication.Event, publication.Event) {
	t.Helper()
	var latched, resolved []publication.Event
	var events []publication.Event
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		events = recorder.Since(mark)
		latched, resolved = nil, nil
		for _, event := range events {
			if event.Source == owner.SourceOwner && event.Kind == owner.EventIndeterminateLatched && event.Detail == key {
				latched = append(latched, event)
			}
		}
		for _, event := range events {
			if len(latched) == 1 && event.Source == owner.SourceOwner && event.Kind == owner.EventIndeterminateResolved && event.Stream == latched[0].Stream {
				resolved = append(resolved, event)
			}
		}
		if len(resolved) != 0 || time.Now().After(deadline) {
			break
		}
	}
	if len(latched) != 1 || latched[0].Stream == "" || len(resolved) != 1 {
		t.Fatalf("want one indeterminate_latched and one indeterminate_resolved event for idempotency key %s, got %+v and %+v", key, latched, resolved)
	}
	l, r := latched[0], resolved[0]
	if r.Error != outcome || r.Route != owner.RouteRPC || r.Connection != l.Connection || r.Method != l.Method {
		t.Fatalf("indeterminate_resolved %+v after %+v; want outcome %s for the same request", r, l, outcome)
	}
	for _, event := range events {
		if event.Source == publication.SourceFence && event.Kind == publication.EventStage && event.Stream == l.Stream {
			t.Fatalf("the unresolved request %s staged a frame: %+v", l.Stream, event)
		}
	}
	if outcome == owner.OrdinaryResolved {
		raised, recovered := false, 0
		for _, event := range events {
			switch {
			case event.Source == publication.SourceFence && event.Kind == publication.EventLatched && event.Seq < l.Seq && event.Error == "ordinary commit outcome unknown: "+l.Method:
				raised = true
			case event.Source == publication.SourceFence && event.Kind == publication.EventLatchRecovered && l.Seq < event.Seq && event.Seq < r.Seq:
				recovered++
			}
		}
		if !raised || recovered != 1 {
			t.Fatalf("resolved commit %s: fence latch raised by it %v, recoveries between its latch and resolution %d; want true and 1", l.Stream, raised, recovered)
		}
	}
	return l, r
}

// resolutionMarks (TEST-ONLY, PostgreSQL) installs the owner's
// Hooks.Resolving as a non-blocking probe: at the start of each resolution
// it takes a transaction-ID mark (xidMarkErr, safe on a server goroutine).
// IDs below the mark were assigned before the resolution began; IDs from it
// on include the drain's own transaction (its Head row lock). The hook is
// removed when the returned function is called.
func resolutionMarks(h *host) (<-chan uint64, func()) {
	marks := make(chan uint64, 4)
	h.hooks.setResolving(func(context.Context) {
		if n, err := h.probe.xidMarkErr(); err == nil {
			select {
			case marks <- n:
			default:
			}
		}
	})
	return marks, func() { h.hooks.setResolving(nil) }
}

// resolutionMark receives the mark of the one resolution after a call.
func resolutionMark(t *testing.T, marks <-chan uint64) uint64 {
	t.Helper()
	select {
	case n := <-marks:
		return n
	case <-time.After(30 * time.Second):
		t.Fatal("no resolution began")
		return 0
	}
}

// drainedOnly requires that every transaction ID in [from, to) ended
// aborted and that there is at least one: from a resolution's start, only
// the owner's drain assigns an ID (its Head row lock) and it rolls back
// without publishing.
func drainedOnly(t *testing.T, label string, outcomes []xidOutcome) {
	t.Helper()
	if len(outcomes) == 0 {
		t.Fatalf("%s: the resolution's drain assigned no transaction ID", label)
	}
	for _, x := range outcomes {
		if x.Status != "aborted" {
			t.Fatalf("%s: transaction %d after the resolution began ended %s, want every one rolled back: %+v", label, x.XID, x.Status, outcomes)
		}
	}
}

// probeXIDStatuses returns pg_xact_status of every transaction ID in
// [from, to) without waiting for running ones (TEST-ONLY).
func probeXIDStatuses(t *testing.T, p *engineProbe, from, to uint64) []xidOutcome {
	t.Helper()
	if to < from || to-from > 1000 {
		t.Fatalf("transaction-ID range [%d, %d) is out of bounds", from, to)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var out []xidOutcome
	for n := from; n < to; n++ {
		status, assigned, err := p.xactStatus(ctx, n)
		if err != nil || !assigned {
			t.Fatalf("TEST-ONLY transaction %d status: assigned %v, %v", n, assigned, err)
		}
		out = append(out, xidOutcome{XID: n, Status: status})
	}
	return out
}

// headLocker returns the xmax of the PostgreSQL store's meta row, read on
// the probe's pinned direct connection (an autocommit SELECT: no
// transaction ID, no lock wait). Every writer takes Head as SELECT ... FOR
// UPDATE of that row and later updates it, so while a writer's transaction
// is in progress after Head, the xmax of the row version others see is that
// writer's transaction ID (32 bits; the fixture cluster is in its first
// transaction-ID epoch). TEST-ONLY.
func headLocker(t *testing.T, p *engineProbe) uint64 {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var xmax string
	if err := p.conn.QueryRowContext(ctx, "SELECT xmax::text FROM plug_postgres.meta WHERE singleton").Scan(&xmax); err != nil {
		t.Fatalf("TEST-ONLY meta row xmax: %v", err)
	}
	n, err := strconv.ParseUint(xmax, 10, 64)
	if err != nil {
		t.Fatalf("TEST-ONLY meta row xmax %q: %v", xmax, err)
	}
	return n
}

// holdsHead reports whether one of statuses is an in-progress transaction
// whose ID is the meta row's head locker.
func holdsHead(statuses []xidOutcome, locker uint64) bool {
	for _, status := range statuses {
		if status.Status == "in progress" && status.XID&0xffffffff == locker {
			return true
		}
	}
	return false
}

// latchedRequest returns the owner's indeterminate_latched event for the
// unresolved commit with idempotency key key, recorded after mark. It
// requires that the fence is latched and that the request staged no frame:
// none of the buffered response reached the fence or the socket.
func latchedRequest(t *testing.T, h *host, recorder *publication.Recorder, mark uint64, key string) publication.Event {
	t.Helper()
	var latched []publication.Event
	events := recorder.Since(mark)
	for _, event := range events {
		if event.Source == owner.SourceOwner && event.Kind == owner.EventIndeterminateLatched && event.Detail == key {
			latched = append(latched, event)
		}
	}
	if len(latched) != 1 || latched[0].Stream == "" {
		t.Fatalf("want exactly one indeterminate_latched event for idempotency key %s, got %+v", key, latched)
	}
	for _, event := range events {
		if event.Source == publication.SourceFence && event.Kind == publication.EventStage && event.Stream == latched[0].Stream {
			t.Fatalf("the latched request %s staged a frame: %+v", latched[0].Stream, event)
		}
	}
	if !h.owner.Fence().Status().Latched {
		t.Fatal("the fence is not latched after an unresolved indeterminate commit")
	}
	return latched[0]
}

// recoverLatch clears the latch through Owner.Recover and checks the trace.
func recoverLatch(t *testing.T, h *host, recorder *publication.Recorder) {
	t.Helper()
	mark := recorder.Mark()
	if err := h.owner.Recover(context.Background()); err != nil {
		t.Fatalf("recover after the indeterminate latch: %v", err)
	}
	if h.owner.Fence().Status().Latched || countKind(recorder.Since(mark), publication.EventLatchRecovered) != 1 {
		t.Fatalf("recover did not clear the latch exactly once: status %+v", h.owner.Fence().Status())
	}
}

// createdBead returns the bead id of a successful bead.create receipt.
func createdBead(t *testing.T, call wireCall) string {
	t.Helper()
	var commit struct {
		Results []struct {
			Ref struct {
				ID string `json:"id"`
			} `json:"ref"`
		} `json:"results"`
	}
	if call.Status != http.StatusOK || call.Reply.Error != nil || json.Unmarshal(call.Reply.Result, &commit) != nil || len(commit.Results) != 1 || commit.Results[0].Ref.ID == "" {
		t.Fatalf("want a bead.create receipt, got %s", describe(call))
	}
	return commit.Results[0].Ref.ID
}

// faultControl is the evidence of one commit-fault control.
type faultControl struct {
	Case            string                  `json:"case"`
	IdempotencyKey  string                  `json:"idempotencyKey"`
	Request         string                  `json:"request"`
	Before          readback                `json:"readbackBefore"`
	AfterFault      readback                `json:"readbackAfterFault"`
	Faulted         wireCall                `json:"faultedCall"`
	ProxyFaults     []proxyFault            `json:"proxyFaults,omitempty"`
	Simulated       []simulatedCommitRecord `json:"simulatedCommits,omitempty"`
	Wrapped         []simulatedWrap         `json:"wrappedTransactions,omitempty"`
	FaultEvents     []publication.Event     `json:"faultEvents,omitempty"`
	XIDs            []xidOutcome            `json:"transactionIdsDuringFault,omitempty"`
	ResolutionMark  uint64                  `json:"transactionIdMarkAtResolution,omitempty"`
	DrainXIDs       []xidOutcome            `json:"transactionIdsFromResolution,omitempty"`
	HeldXIDs        []xidOutcome            `json:"transactionIdsWhileHeld,omitempty"`
	HeadLocker      uint64                  `json:"headLockerWhileHeld,omitempty"`
	LockOpens       *lockOpens              `json:"lockOpensDuringFault,omitempty"`
	EngineBefore    *engineSample           `json:"engineBeforeFault,omitempty"`
	EngineAfter     *engineSample           `json:"engineAfterFault,omitempty"`
	EngineDiff      string                  `json:"engineDiff,omitempty"`
	Bead            string                  `json:"bead,omitempty"`
	Retry           wireCall                `json:"retry"`
	RetryRequest    string                  `json:"retryRequest"`
	AfterRetry      readback                `json:"readbackAfterRetry"`
	RetryBeadExists bool                    `json:"retryBeadExists"`
	Latched         publication.Event       `json:"latchedEvent,omitempty"`
	Resolved        publication.Event       `json:"resolvedEvent,omitempty"`
	// ServingAfterFault: admission was open again after the faulted call,
	// without Owner.Recover.
	ServingAfterFault bool `json:"servingAfterFault"`
}

func beadCreate(c *conn, token, label, title, key string) wireCall {
	return c.call(token, label, "bead.create", map[string]any{"type": "issue", "fields": map[string]any{"title": title}},
		map[string]any{"project": project, "idempotencyKey": key, "return": "full"})
}

func proxyCommitCutControls(t *testing.T, h *host, recorder *publication.Recorder, c *conn, proxy *pgProxy) faultControl {
	t.Helper()
	direct := directStore(t, h.e)
	by := worker("f6i-cut")
	token := h.issue(by)
	key := idem("f6i-commit-cut")
	out := faultControl{Case: "commit-cut", IdempotencyKey: key}
	out.Before = directReadback(t, direct, by, "bead.create", key)
	if out.Before.Receipt {
		t.Fatal("commit cut: a receipt exists before the call")
	}
	baseline := len(proxy.faultLog())

	h.renew()
	marks, unhook := resolutionMarks(h)
	defer unhook()
	from := h.probe.xidMark(t)
	proxy.armCommitCut()
	mark := recorder.Mark()
	out.Faulted = beadCreate(c, token, "f6i-cut", "f6 commit cut", key)
	// The owner latched, drained the store's Head and reopened admission
	// before it answered.
	unknownOutcome(t, out.Faulted, key, unknownRetryHint)
	out.Latched, out.Resolved = resolvedRequest(t, recorder, mark, key, owner.OrdinaryResolved)
	out.Request = out.Latched.Stream
	out.ServingAfterFault = h.owner.Fence().Serving()
	if !out.ServingAfterFault {
		t.Fatalf("commit cut: admission is not open after the owner's resolution: %+v", h.owner.Fence().Status())
	}
	// The server never received COMMIT: the write transaction ended
	// aborted before the resolution began, and nothing is left in progress.
	// A committed ID in the window is expected: before the write
	// transaction locks new keys, the PostgreSQL driver inserts their
	// placeholder lock rows in autocommit on its separate lock connection
	// (Store.ensureLockKeys); they carry no graph state (the readback below
	// shows no publication). From the resolution's start, only the drain
	// assigned an ID, and it rolled back.
	out.ResolutionMark = resolutionMark(t, marks)
	out.XIDs = h.probe.xidOutcomes(t, from, out.ResolutionMark)
	aborted := 0
	for _, x := range out.XIDs {
		if x.Status == "aborted" {
			aborted++
		}
	}
	if aborted == 0 {
		t.Fatalf("commit cut: no transaction ID assigned during the request before its resolution aborted: %+v", out.XIDs)
	}
	out.DrainXIDs = h.probe.xidOutcomes(t, out.ResolutionMark, h.probe.xidMark(t))
	drainedOnly(t, "commit cut", out.DrainXIDs)
	out.ProxyFaults = proxy.faultLog()[baseline:]
	if len(out.ProxyFaults) != 1 || out.ProxyFaults[0].Mode != proxyCommitCut || proxy.armed() {
		t.Fatalf("commit cut: want exactly one recorded cut, got %+v (armed %v)", out.ProxyFaults, proxy.armed())
	}
	out.AfterFault = directReadback(t, direct, by, "bead.create", key)
	if out.AfterFault != out.Before {
		t.Fatalf("commit cut: the cut COMMIT published: before %+v after %+v", out.Before, out.AfterFault)
	}

	// The retry with the same key commits exactly once, without any
	// operator recovery.
	h.renew()
	mark = recorder.Mark()
	out.Retry = beadCreate(c, token, "f6i-cut", "f6 commit cut", key)
	out.RetryRequest = frameOf(t, recorder, mark, publication.CredentialKey(token)).Stream
	out.Bead = createdBead(t, out.Retry)
	if out.Retry.Reply.Meta.Replayed {
		t.Fatalf("commit cut: the retry replayed a receipt: %s", describe(out.Retry))
	}
	out.AfterRetry = directReadback(t, direct, by, "bead.create", key)
	out.RetryBeadExists = directBeadExists(t, direct, out.Bead)
	if !out.AfterRetry.Receipt || out.AfterRetry.Head != out.Before.Head+1 || !out.RetryBeadExists {
		t.Fatalf("commit cut: the retry did not commit exactly once: before %+v after %+v bead %v", out.Before, out.AfterRetry, out.RetryBeadExists)
	}
	if len(proxy.faultLog()) != baseline+1 {
		t.Fatalf("commit cut: the retry was faulted too: %+v", proxy.faultLog())
	}
	return out
}

func proxyAckDropControls(t *testing.T, h *host, recorder *publication.Recorder, c *conn, proxy *pgProxy) faultControl {
	t.Helper()
	direct := directStore(t, h.e)
	by := worker("f6i-ackdrop")
	token := h.issue(by)
	key := idem("f6i-commit-ack-drop")
	out := faultControl{Case: "commit-ack-drop", IdempotencyKey: key}
	out.Before = directReadback(t, direct, by, "bead.create", key)
	if out.Before.Receipt {
		t.Fatal("commit ack drop: a receipt exists before the call")
	}
	baseline := len(proxy.faultLog())

	// The COMMIT reaches PostgreSQL and publishes; its acknowledgement is
	// withheld. The driver reports an unknown outcome and the writer
	// resolves it from its own durable receipt, so the caller gets the
	// committed receipt.
	h.renew()
	from := h.probe.xidMark(t)
	proxy.armCommitAckDrop()
	mark := recorder.Mark()
	out.Faulted = beadCreate(c, token, "f6i-ackdrop", "f6 commit ack drop", key)
	out.Request = frameOf(t, recorder, mark, publication.CredentialKey(token)).Stream
	// The withheld acknowledgement belonged to a transaction that committed.
	out.XIDs = h.probe.xidOutcomes(t, from, h.probe.xidMark(t))
	committed := 0
	for _, x := range out.XIDs {
		if x.Status == "committed" {
			committed++
		}
	}
	if committed == 0 {
		t.Fatalf("commit ack drop: no transaction ID assigned during the request committed: %+v", out.XIDs)
	}
	out.ProxyFaults = proxy.faultLog()[baseline:]
	if len(out.ProxyFaults) != 1 || out.ProxyFaults[0].Mode != proxyCommitAckDrop || out.ProxyFaults[0].Tag != "COMMIT" || proxy.armed() {
		t.Fatalf("commit ack drop: want exactly one withheld COMMIT acknowledgement, got %+v (armed %v)", out.ProxyFaults, proxy.armed())
	}
	out.Bead = createdBead(t, out.Faulted)
	if out.Faulted.Reply.Meta.Replayed {
		t.Fatalf("commit ack drop: the resolved write reported a replay: %s", describe(out.Faulted))
	}
	out.AfterFault = directReadback(t, direct, by, "bead.create", key)
	if !out.AfterFault.Receipt || out.AfterFault.Head != out.Before.Head+1 || !directBeadExists(t, direct, out.Bead) {
		t.Fatalf("commit ack drop: the COMMIT did not publish exactly once: before %+v after %+v", out.Before, out.AfterFault)
	}

	// The retry with the same key replays the stored receipt.
	h.renew()
	mark = recorder.Mark()
	out.Retry = beadCreate(c, token, "f6i-ackdrop", "f6 commit ack drop", key)
	out.RetryRequest = frameOf(t, recorder, mark, publication.CredentialKey(token)).Stream
	if bead := createdBead(t, out.Retry); bead != out.Bead || !out.Retry.Reply.Meta.Replayed {
		t.Fatalf("commit ack drop: the retry did not replay bead %s: %s", out.Bead, describe(out.Retry))
	}
	out.AfterRetry = directReadback(t, direct, by, "bead.create", key)
	out.RetryBeadExists = directBeadExists(t, direct, out.Bead)
	if out.AfterRetry != out.AfterFault || !out.RetryBeadExists {
		t.Fatalf("commit ack drop: the replay changed the store: %+v -> %+v", out.AfterFault, out.AfterRetry)
	}
	if len(proxy.faultLog()) != baseline+1 {
		t.Fatalf("commit ack drop: the retry was faulted too: %+v", proxy.faultLog())
	}
	return out
}

// heldCreate arms the TEST-ONLY COMMIT hold and sends one bead.create with
// key (and _meta.deadlineMs when deadline is positive) until its COMMIT is
// held. A create refused before its COMMIT with the retryable
// authz_unavailable (a loaded host) is sent again with the same key on a
// fresh arm, at most f6MaxAttempts times. It returns the hold, the pending
// call, the transaction-ID mark and the recorder mark taken before the
// held attempt.
func heldCreate(t *testing.T, h *host, recorder *publication.Recorder, proxy *pgProxy, c *conn, token, label, title, key string, deadline int) (*proxyHold, <-chan asyncCall, uint64, uint64) {
	t.Helper()
	meta := map[string]any{"project": project, "idempotencyKey": key, "return": "full"}
	if deadline > 0 {
		meta["deadlineMs"] = deadline
	}
	for attempt := 1; ; attempt++ {
		h.renew()
		from := h.probe.xidMark(t)
		hold := proxy.armCommitHold()
		mark := recorder.Mark()
		pending := c.goCall(token, label, "bead.create", map[string]any{"type": "issue", "fields": map[string]any{"title": title}}, meta)
		select {
		case <-hold.held:
			return hold, pending, from, mark
		case got := <-pending:
			proxy.disarm()
			if got.err == nil && authzUnavailable(got.call) && attempt < f6MaxAttempts {
				t.Logf("%s: attempt %d refused before COMMIT: %s", label, attempt, describe(got.call))
				continue
			}
			t.Fatalf("%s: the create answered without reaching COMMIT: %s %v", label, describe(got.call), got.err)
		case <-time.After(30 * time.Second):
			t.Fatalf("%s: the create's COMMIT was never held", label)
		}
	}
}

// heldWriter requires that a writer transaction is in progress and holds
// Head while its COMMIT is held: one in-progress ID since from is the meta
// row's head locker. It returns the statuses and the locker.
func heldWriter(t *testing.T, label string, h *host, from uint64) ([]xidOutcome, uint64) {
	t.Helper()
	statuses := probeXIDStatuses(t, h.probe, from, h.probe.xidMark(t))
	locker := headLocker(t, h.probe)
	if !holdsHead(statuses, locker) {
		t.Fatalf("%s: no in-progress writer transaction holds Head while its COMMIT is held: locker %d, transactions %+v", label, locker, statuses)
	}
	return statuses, locker
}

// lockerAborted requires that the held writer's transaction (the head
// locker) ended aborted.
func lockerAborted(t *testing.T, label string, outcomes []xidOutcome, locker uint64) {
	t.Helper()
	for _, x := range outcomes {
		if x.XID&0xffffffff == locker {
			if x.Status != "aborted" {
				t.Fatalf("%s: the held writer's transaction %d ended %s, want aborted", label, x.XID, x.Status)
			}
			return
		}
	}
	t.Fatalf("%s: the held writer's transaction (locker %d) is not among %+v", label, locker, outcomes)
}

// proxyCommitHoldControls proves the TEST-ONLY COMMIT hold. Positive: while
// the proxy holds a bead.create's COMMIT the caller has no answer and the
// writer's transaction is in progress holding Head (the meta row's xmax is
// its ID); releasing the hold closes the connection, the server never
// receives COMMIT and the transaction aborts before the owner's resolution
// begins, so the caller gets the resolved typed unknown outcome and nothing
// is committed. Negative: the disarmed proxy does not hold the retry with
// the same key, which commits once.
func proxyCommitHoldControls(t *testing.T, h *host, recorder *publication.Recorder, c *conn, proxy *pgProxy) faultControl {
	t.Helper()
	const label = "commit hold"
	direct := directStore(t, h.e)
	by := worker("f6i-hold")
	token := h.issue(by)
	key := idem("f6i-commit-hold")
	out := faultControl{Case: "commit-hold", IdempotencyKey: key}
	out.Before = directReadback(t, direct, by, "bead.create", key)
	if out.Before.Receipt {
		t.Fatal("commit hold: a receipt exists before the call")
	}
	baseline := len(proxy.faultLog())
	marks, unhook := resolutionMarks(h)
	defer unhook()
	hold, pending, from, mark := heldCreate(t, h, recorder, proxy, c, token, "f6i-hold", "f6 commit hold", key, 0)
	out.HeldXIDs, out.HeadLocker = heldWriter(t, label, h, from)
	select {
	case got := <-pending:
		t.Fatalf("commit hold: the caller answered while its COMMIT was held: %s %v", describe(got.call), got.err)
	default:
	}
	hold.release()
	out.Faulted = await(t, pending)
	unknownOutcome(t, out.Faulted, key, unknownRetryHint)
	out.Latched, out.Resolved = resolvedRequest(t, recorder, mark, key, owner.OrdinaryResolved)
	out.Request = out.Latched.Stream
	out.ServingAfterFault = h.owner.Fence().Serving()
	if !out.ServingAfterFault {
		t.Fatalf("commit hold: admission is not open after the owner's resolution: %+v", h.owner.Fence().Status())
	}
	out.ResolutionMark = resolutionMark(t, marks)
	out.XIDs = h.probe.xidOutcomes(t, from, out.ResolutionMark)
	lockerAborted(t, label, out.XIDs, out.HeadLocker)
	out.DrainXIDs = h.probe.xidOutcomes(t, out.ResolutionMark, h.probe.xidMark(t))
	drainedOnly(t, label, out.DrainXIDs)
	out.ProxyFaults = proxy.faultLog()[baseline:]
	if len(out.ProxyFaults) != 2 || out.ProxyFaults[0].Mode != proxyCommitHold || out.ProxyFaults[1].Mode != proxyCommitHoldCut ||
		out.ProxyFaults[1].Tag != proxyHoldReleased || out.ProxyFaults[0].Connection != out.ProxyFaults[1].Connection || proxy.armed() {
		t.Fatalf("commit hold: want one hold released by the test, got %+v (armed %v)", out.ProxyFaults, proxy.armed())
	}
	out.AfterFault = directReadback(t, direct, by, "bead.create", key)
	if out.AfterFault != out.Before {
		t.Fatalf("commit hold: the held COMMIT published: before %+v after %+v", out.Before, out.AfterFault)
	}

	// Negative control: the disarmed proxy does not hold the retry.
	h.renew()
	mark = recorder.Mark()
	out.Retry = beadCreate(c, token, "f6i-hold", "f6 commit hold", key)
	out.RetryRequest = frameOf(t, recorder, mark, publication.CredentialKey(token)).Stream
	out.Bead = createdBead(t, out.Retry)
	if out.Retry.Reply.Meta.Replayed {
		t.Fatalf("commit hold: the retry replayed a receipt: %s", describe(out.Retry))
	}
	out.AfterRetry = directReadback(t, direct, by, "bead.create", key)
	out.RetryBeadExists = directBeadExists(t, direct, out.Bead)
	if !out.AfterRetry.Receipt || out.AfterRetry.Head != out.Before.Head+1 || !out.RetryBeadExists {
		t.Fatalf("commit hold: the retry did not commit exactly once: before %+v after %+v bead %v", out.Before, out.AfterRetry, out.RetryBeadExists)
	}
	if len(proxy.faultLog()) != baseline+2 {
		t.Fatalf("commit hold: the retry was held too: %+v", proxy.faultLog())
	}
	return out
}

// surfaceControl is the evidence of the exact-surface check controls.
type surfaceControl struct {
	InnerType           string   `json:"innerType"`
	InnerMethods        int      `json:"innerExportedMethods"`
	ImplementsSurface   bool     `json:"innerImplementsSqliteWriteSurface"`
	WrapperMissing      []string `json:"wrapperMissing"`
	WrapperExtra        []string `json:"wrapperExtra"`
	WriteTxOnlyHides    int      `json:"writeTxOnlyWrapperHides"`
	WriteTxOnlyExamples []string `json:"writeTxOnlyHidesExamples"`
}

// writeTxOnlyWrapper is the negative control of the surface check: a
// wrapper that embeds only driver.WriteTx hides every optional interface.
type writeTxOnlyWrapper struct{ driver.WriteTx }

// simulatedSurfaceControls runs the exact-surface check on a write
// transaction of an independent scratch SQLite store: the simulated wrapper
// must match it exactly (positive), and a WriteTx-only wrapper must be
// reported as hiding methods (negative).
func simulatedSurfaceControls(t *testing.T) surfaceControl {
	t.Helper()
	ctx := context.Background()
	store, err := (sqlite.Driver{}).Open(ctx, driver.Config{DSN: filepath.Join(t.TempDir(), "surface-control.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	lease, err := store.Lease(ctx, "f6i-surface-control", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lease.Release(ctx) }()
	tx, err := store.Write(ctx, lease)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()
	inner := reflect.TypeOf(tx)
	_, implements := tx.(sqliteWriteSurface)
	out := surfaceControl{InnerType: inner.String(), InnerMethods: inner.NumMethod(), ImplementsSurface: implements}
	out.WrapperMissing, out.WrapperExtra = surfaceDiff(inner, reflect.TypeOf(&simulatedIndeterminateTx{}))
	if !implements || len(out.WrapperMissing) != 0 || len(out.WrapperExtra) != 0 {
		t.Errorf("simulated surface: the wrapper differs from %s: missing %v extra %v (implements %v)", inner, out.WrapperMissing, out.WrapperExtra, implements)
	}
	hidden, _ := surfaceDiff(inner, reflect.TypeOf(&writeTxOnlyWrapper{}))
	out.WriteTxOnlyHides = len(hidden)
	if len(hidden) > 5 {
		out.WriteTxOnlyExamples = hidden[:5]
	} else {
		out.WriteTxOnlyExamples = hidden
	}
	if len(hidden) == 0 {
		t.Errorf("simulated surface: the check did not notice a WriteTx-only wrapper")
	}
	return out
}

func simulatedCommitControls(t *testing.T, h *host, recorder *publication.Recorder, c *conn, probe *lockProbe) faultControl {
	t.Helper()
	direct := directStore(t, h.e)
	by := worker("f6i-simulated")
	token := h.issue(by)
	key := idem("f6i-simulated-commit")
	out := faultControl{Case: "simulated-indeterminate-commit", IdempotencyKey: key}
	out.Before = directReadback(t, direct, by, "bead.create", key)
	if out.Before.Receipt {
		t.Fatal("simulated commit: a receipt exists before the call")
	}

	h.renew()
	fault := h.store.armSimulatedIndeterminateCommit(t, matchKeyMethod(publication.CredentialKey(token), "bead.create"))
	before := h.probe.sample(t)
	probe.mark("simulated-start")
	mark := recorder.Mark()
	out.Faulted = beadCreate(c, token, "f6i-simulated", "f6 simulated commit", key)
	// The owner latched, drained the store's Head and reopened admission
	// before it answered.
	unknownOutcome(t, out.Faulted, key, unknownRetryHint)
	out.Latched, out.Resolved = resolvedRequest(t, recorder, mark, key, owner.OrdinaryResolved)
	out.ServingAfterFault = h.owner.Fence().Serving()
	if !out.ServingAfterFault {
		t.Fatalf("simulated commit: admission is not open after the owner's resolution: %+v", h.owner.Fence().Status())
	}
	probe.mark("simulated-end")
	after := h.probe.sample(t)
	stage := out.Latched
	out.Request = stage.Stream
	// COMMIT was not performed: the write and the owner's drain took the
	// head lock, but nothing opened the publication gate (no BEGIN
	// IMMEDIATE) and the engine saw no write.
	opens := probe.count("simulated-start", "simulated-end")
	out.LockOpens, out.EngineBefore, out.EngineAfter = &opens, &before, &after
	same, diff := h.probe.sameWrites(before, after)
	out.EngineDiff = diff
	if opens.Publication != 0 || opens.Head < 1 || !same {
		t.Fatalf("simulated commit: want a head-lock open, no publication-lock open and no engine write, got %+v (%s)", opens, diff)
	}
	out.Simulated, out.Wrapped = fault.fired(), fault.wrapped()
	if len(out.Simulated) != 1 || out.Simulated[0].Outcome != simulatedReportedUnknown || out.Simulated[0].Call != "Commit" ||
		out.Simulated[0].Request != stage.Stream || out.Simulated[0].IdempotencyKey != key || fault.boundRequest() != stage.Stream {
		t.Fatalf("simulated commit: want one reported-unknown Commit for request %s, got %+v (bound %q)", stage.Stream, out.Simulated, fault.boundRequest())
	}
	for _, wrap := range out.Wrapped {
		if !wrap.SurfaceEqual || wrap.Request != stage.Stream {
			t.Fatalf("simulated commit: wrapped transaction %+v", wrap)
		}
	}
	for _, event := range recorder.Since(mark) {
		if event.Kind == storeFaultInjected {
			out.FaultEvents = append(out.FaultEvents, event)
		}
	}
	if len(out.FaultEvents) != 1 || out.FaultEvents[0].Source != publication.SourceStore || out.FaultEvents[0].Stream != stage.Stream ||
		out.FaultEvents[0].Connection != stage.Connection || out.FaultEvents[0].Error != simulatedCommitLabel {
		t.Fatalf("simulated commit: want one fault_injected store event for request %s, got %+v", stage.Stream, out.FaultEvents)
	}
	out.AfterFault = directReadback(t, direct, by, "bead.create", key)
	if out.AfterFault != out.Before {
		t.Fatalf("simulated commit: something published: before %+v after %+v", out.Before, out.AfterFault)
	}

	// The fault is spent: the retry with the same key commits exactly once,
	// without any operator recovery.
	h.renew()
	mark = recorder.Mark()
	out.Retry = beadCreate(c, token, "f6i-simulated", "f6 simulated commit", key)
	out.RetryRequest = frameOf(t, recorder, mark, publication.CredentialKey(token)).Stream
	out.Bead = createdBead(t, out.Retry)
	if out.Retry.Reply.Meta.Replayed {
		t.Fatalf("simulated commit: the retry replayed a receipt: %s", describe(out.Retry))
	}
	if countKind(recorder.Since(mark), storeFaultInjected) != 0 || len(fault.fired()) != 1 {
		t.Fatalf("simulated commit: the spent fault fired again")
	}
	out.AfterRetry = directReadback(t, direct, by, "bead.create", key)
	out.RetryBeadExists = directBeadExists(t, direct, out.Bead)
	if !out.AfterRetry.Receipt || out.AfterRetry.Head != out.Before.Head+1 || !out.RetryBeadExists {
		t.Fatalf("simulated commit: the retry did not commit exactly once: before %+v after %+v bead %v", out.Before, out.AfterRetry, out.RetryBeadExists)
	}
	return out
}

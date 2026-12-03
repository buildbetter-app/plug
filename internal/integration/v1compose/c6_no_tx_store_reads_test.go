package v1compose_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authorityfloor"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/server/owner"
	"github.com/buildbetter-app/plugs/internal/server/v1compose"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Cell C6 fixture names. The control keys live in the host-owned principal/
// namespace so RunProtectedWrite accepts them; nothing else reads them.
const (
	c6Cell          = "C6-no-tx-store-reads"
	c6ControlMethod = "test.control"
	c6ControlKey    = "principal/v1compose/control"
	c6BaselineKey   = "principal/v1compose/control-baseline"
	c6MutationKey   = "principal/v1compose/control-load-after-lock"
)

// c6StopID is the shape of an answered stop ID.
var c6StopID = regexp.MustCompile(`^stop:[0-9a-f]{32}$`)

// c6AdmissionReads are the only store-level calls a refused pre-dispatch
// admission attempt may have made: the transport's authentication runs the
// binding-aware provider, whose registry resolver (principal.Load over the
// admission copy, principal.admissionStore) reads the caller's registry
// checkpoints with driver.CheckpointStore.LoadCheckpoint and nothing else. A
// refused attempt's Meta, Read or Health, any save, session or lease call,
// Migrate, index build or Write is not one of them.
var c6AdmissionReads = map[string]bool{"LoadCheckpoint": true}

// c6Phases is the only transaction shape a protected or journal writer may
// have: open, Lock, Head, then the no-op commit. A store-level call inside it
// would be recorded as a violation by the strict wrapper.
var c6Phases = []string{"open", "lock", "head", "commit"}

// c6Row is one driven operation of the per-operation evidence table.
type c6Row struct {
	Operation    string     `json:"operation"`
	Route        string     `json:"route"`
	Wrapper      int        `json:"wrapper"`
	FenceCommits []string   `json:"fenceCommits"`
	Request      string     `json:"request,omitempty"`
	Transactions []txRecord `json:"transactions"`
	Outcomes     []string   `json:"outcomes"`
	// CallsBeforeTx is, for each write transaction in order, the number of
	// store-level calls the operation made since its start (or since the
	// previous transaction's Write) before that transaction's Write.
	CallsBeforeTx []int `json:"callsBeforeEachTransaction"`
	// CallsAfterLastTx counts store-level calls after the last Write (all of
	// them after that transaction ended, or they would be violations).
	CallsAfterLastTx int            `json:"callsAfterLastTransaction"`
	CallOps          map[string]int `json:"callOps"`
	AttributedCalls  int            `json:"callsAttributedToRequest,omitempty"`
	// Connection is the HTTP request's connection (its owner dispatch
	// event's).
	Connection string `json:"connection,omitempty"`
	// Attribution is, per transaction, whose context it and the store-level
	// calls leading to it run on: "request", "owner-floor-sender" or "none".
	Attribution []string `json:"transactionAttribution,omitempty"`
	// AdmissionRetries counts callToken's authn_unavailable retries during
	// the operation, and RefusedAttempts lists, per refused attempt's request
	// identity, the store-level reads it made before its retry was
	// dispatched (see c6Account).
	AdmissionRetries int                    `json:"admissionRetries,omitempty"`
	RefusedAttempts  map[string][]storeCall `json:"refusedAttemptCalls,omitempty"`
	Violations       []storeCall            `json:"violations"`
}

// c6Wrappers tracks every instrumented wrapper the cell used and how many
// transactions the driven-operation table accounts for on each.
type c6Wrappers struct {
	stores    []*instrStore
	accounted map[*instrStore]int
}

func (w *c6Wrappers) index(store *instrStore) int {
	for i, s := range w.stores {
		if s == store {
			return i + 1
		}
	}
	w.stores = append(w.stores, store)
	return len(w.stores)
}

// c6Expect is what c6Account requires of one operation beyond its wrapper
// marks.
type c6Expect struct {
	// committed lists the fence intent methods the transactions committed
	// through, in order.
	committed []string
	// request is the request identity the owner bound for an HTTP operation
	// ("" for trusted offline and owner lifecycle operations, which run under
	// the test's background context), and connection the connection of its
	// owner dispatch event.
	request, connection string
	// floorSender marks, per transaction, the ones the owner's single floor
	// sender commits (nil marks none).
	floorSender []bool
	// retries counts callToken's authn_unavailable retries during the
	// operation, and streams holds every trace stream recorded during it.
	retries int
	streams map[string]bool
}

// c6Account builds the row of one operation from a wrapper mark and requires
// the exact accounting: zero store-level calls while a transaction was open,
// exactly len(committed) transactions, each committed with the canonical
// phase shape and staging only its own plane (the owner journal key for the
// journal's methods, host-owned protected keys otherwise), and no
// transaction left open.
//
// Attribution is required per transaction and per Write segment (the calls
// after the previous transaction's Write, through the transaction's own
// Write). A transaction the owner's single floor sender commits (the stop's
// floor confirmation) runs on the owner-lifetime context, never the
// caller's, so it and its segment's calls carry no request and no connection,
// and it runs on a goroutine of its own; nothing may follow it. Every other
// transaction and segment carries the operation's request ("" for trusted
// offline and owner lifecycle operations), and each call or transaction of
// an HTTP request also carries its connection; calls after the last Write
// belong to the operation's own path. The fence binds a floor-sender
// transaction to its operation instead (c6StopChain).
//
// One exception is a pre-dispatch admission retry. callToken retries an
// authn_unavailable answer that the fence trace shows never reached
// dispatch, and the refused attempt may already have made registry reads
// under its own request identity. A call carrying an identity X other than
// the request and "" is accepted only when X appears in no trace stream of
// the operation (no dispatch and no owner refusal after dispatch), every
// call carrying X is one of the authentication path's registry reads
// (c6AdmissionReads: only LoadCheckpoint) made before the request's first
// call, no transaction carries X, and the operation saw at least as many
// retries as distinct identities X. Any other call of X, a write or a
// store-level mutation outside a transaction included, fails the cell.
func (h *host) c6Account(w *c6Wrappers, table *[]c6Row, name, route string, store *instrStore, calls, txs int, want c6Expect) c6Row {
	h.t.Helper()
	count := len(want.committed)
	if want.floorSender != nil && len(want.floorSender) != count {
		h.t.Fatalf("%s: %d floor-sender marks for %d transactions", name, len(want.floorSender), count)
	}
	sender := func(i int) bool { return i < len(want.floorSender) && want.floorSender[i] }
	// attributed is the request and connection of transaction i and of the
	// calls of its segment.
	attributed := func(i int) (string, string) {
		if sender(i) {
			return "", ""
		}
		return want.request, want.connection
	}
	got, violations, done := store.since(calls, txs)
	row := c6Row{Operation: name, Route: route, Wrapper: w.index(store), Request: want.request, Connection: want.connection, Transactions: done,
		FenceCommits: want.committed, CallOps: map[string]int{}, AdmissionRetries: want.retries, Violations: append([]storeCall{}, violations...)}
	for i := 0; i < count; i++ {
		switch {
		case sender(i):
			row.Attribution = append(row.Attribution, "owner-floor-sender")
		case want.request != "":
			row.Attribution = append(row.Attribution, "request")
		default:
			row.Attribution = append(row.Attribution, "none")
		}
	}
	firstRequestCall := -1
	for i, call := range got {
		if want.request != "" && call.Request == want.request {
			firstRequestCall = i
			break
		}
	}
	type foreignCall struct {
		at   int
		call storeCall
	}
	foreign := map[string][]foreignCall{}
	var misattributed []storeCall
	n, segment := 0, 0
	for i, call := range got {
		row.CallOps[call.Op]++
		if want.request != "" && call.Request == want.request {
			row.AttributedCalls++
		}
		wantRequest, wantConnection := want.request, want.connection
		if segment < count {
			wantRequest, wantConnection = attributed(segment)
		}
		switch {
		case call.Request == wantRequest && (wantRequest == "" || call.Connection == wantConnection):
		case want.request != "" && call.Request != "" && call.Request != want.request:
			foreign[call.Request] = append(foreign[call.Request], foreignCall{at: i, call: call})
		default:
			misattributed = append(misattributed, call)
		}
		if call.Op == "Write" {
			row.CallsBeforeTx = append(row.CallsBeforeTx, n)
			n = 0
			segment++
			continue
		}
		n++
	}
	row.CallsAfterLastTx = n
	for _, tx := range done {
		row.Outcomes = append(row.Outcomes, tx.Outcome)
	}
	for x, calls := range foreign {
		if row.RefusedAttempts == nil {
			row.RefusedAttempts = map[string][]storeCall{}
		}
		for _, c := range calls {
			row.RefusedAttempts[x] = append(row.RefusedAttempts[x], c.call)
		}
	}
	*table = append(*table, row)
	if len(violations) != 0 {
		h.t.Fatalf("%s: %d store-level calls while a write transaction was open: %+v", name, len(violations), violations)
	}
	if len(done) != count || len(row.CallsBeforeTx) != count {
		h.t.Fatalf("%s: %d transactions ended (%d Write calls), want %d: %+v", name, len(done), len(row.CallsBeforeTx), count, done)
	}
	requestGoroutines := map[uint64]bool{}
	for i, tx := range done {
		if !sender(i) {
			requestGoroutines[tx.Goroutine] = true
		}
	}
	for i, tx := range done {
		if tx.Outcome != "committed" || !slices.Equal(tx.Phases, c6Phases) {
			h.t.Fatalf("%s: transaction %d outcome %s phases %v, want committed with %v", name, tx.ID, tx.Outcome, tx.Phases, c6Phases)
		}
		if request, connection := attributed(i); tx.Request != request || tx.Connection != connection {
			h.t.Fatalf("%s: transaction %d attributed to request %q connection %q, want %q and %q", name, tx.ID, tx.Request, tx.Connection, request, connection)
		}
		if sender(i) && (tx.Goroutine == 0 || requestGoroutines[tx.Goroutine]) {
			h.t.Fatalf("%s: transaction %d (%s) is not the owner floor sender's: goroutine %d, request-path goroutines %v", name, tx.ID, want.committed[i], tx.Goroutine, requestGoroutines)
		}
		journal := want.committed[i] == owner.StopMethod || strings.HasPrefix(want.committed[i], "owner.")
		for _, key := range tx.Staged {
			if journal && key != journalKey || !journal && !principal.ProtectedNamespace(key) {
				h.t.Fatalf("%s: transaction %d (%s) staged %v outside its plane", name, tx.ID, want.committed[i], tx.Staged)
			}
		}
		if len(tx.Staged) == 0 {
			h.t.Fatalf("%s: transaction %d staged nothing", name, tx.ID)
		}
	}
	if len(misattributed) != 0 {
		h.t.Fatalf("%s: %d of %d store-level calls do not carry their segment's attribution %v (request %q, connection %q): %+v",
			name, len(misattributed), len(got), row.Attribution, want.request, want.connection, misattributed)
	}
	if count > 0 && sender(count-1) && n != 0 {
		h.t.Fatalf("%s: %d store-level calls after the floor sender's confirmation", name, n)
	}
	for x, calls := range foreign {
		for _, c := range calls {
			if want.streams[x] || !c6AdmissionReads[c.call.Op] || firstRequestCall < 0 || c.at > firstRequestCall {
				h.t.Fatalf("%s: call %+v of another request %q is not a refused attempt's registry read before the request's first call (traced %v, admission read %v, first request call %d)",
					name, c.call, x, want.streams[x], c6AdmissionReads[c.call.Op], firstRequestCall)
			}
		}
		for _, tx := range done {
			if tx.Request == x {
				h.t.Fatalf("%s: transaction %d belongs to the refused attempt %q", name, tx.ID, x)
			}
		}
	}
	if len(foreign) > want.retries {
		h.t.Fatalf("%s: store-level calls of %d other requests, but only %d admission retries", name, len(foreign), want.retries)
	}
	if open := store.openCount(); open != 0 {
		h.t.Fatalf("%s: %d write transactions still open", name, open)
	}
	w.accounted[store] += count
	return row
}

// c6Committed lists the fence intent methods of the committed events
// recorded after mark, in order.
func (h *host) c6Committed(mark uint64) []string {
	var out []string
	for _, event := range h.record.Since(mark) {
		if event.Source == publication.SourceFence && event.Kind == publication.EventCommitted {
			out = append(out, event.Method)
		}
	}
	return out
}

// c6Measure drives one operation on the current wrapper and requires that
// the fence committed exactly the listed intents meanwhile (one per write
// transaction). floorSender marks the transactions the owner's floor sender
// commits (nil for none). fn returns the request identity the owner bound for
// an HTTP operation, or "".
func (h *host) c6Measure(w *c6Wrappers, table *[]c6Row, name, route string, committed []string, floorSender []bool, fn func() string) {
	h.t.Helper()
	store := h.store
	calls, txs := store.mark()
	mark := h.record.Mark()
	retries := h.admissionRetries
	request := fn()
	if store != h.store {
		h.t.Fatalf("%s: the instrumented wrapper changed during the operation", name)
	}
	if got := h.c6Committed(mark); !slices.Equal(got, committed) {
		h.t.Fatalf("%s: fence committed %v, want %v", name, got, committed)
	}
	want := c6Expect{committed: committed, request: request, floorSender: floorSender, retries: h.admissionRetries - retries, streams: map[string]bool{}}
	for _, event := range h.record.Since(mark) {
		if event.Stream != "" {
			want.streams[event.Stream] = true
		}
		if request != "" && event.Source == owner.SourceOwner && event.Kind == owner.EventDispatch && event.Stream == request {
			want.connection = event.Connection
		}
	}
	if request != "" && want.connection == "" {
		h.t.Fatalf("%s: no owner dispatch with a connection for request %s", name, request)
	}
	h.c6Account(w, table, name, route, store, calls, txs, want)
}

// c6Repeat returns n copies of method.
func c6Repeat(method string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = method
	}
	return out
}

// c6Wire runs one public-route call and returns the request identity the
// owner bound to it (labelled trace readback).
func (h *host) c6Wire(method string, fn func()) string {
	h.t.Helper()
	mark := h.record.Mark()
	fn()
	request, _ := h.requestEvents(mark, method)
	return request
}

// C6-no-tx-store-reads: the instrumented driver.Store wrapper shared by every
// component of the composed owner host refuses (strict) and records any
// store-level call made while one of its write transactions is open. The
// cell drives, strictly sequentially on a quiesced host, the owner journal
// (term start, the keyed stop and its floor confirmation, the clean close
// and the next start), every protected registry mutation, enrollment, and
// auth.stepUp.begin/complete and identity.stop over the public route, and
// accounts for every write transaction each operation opened, with zero
// violations. Positive controls prove the tripwire sees both windows (after
// Lock/Head, and inside the pre-COMMIT callback), and a local writer in the
// old reviewed shape (a checkpoint load after Lock) is refused.
func TestC6NoTxStoreReads(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e engine) {
		h := newBareHost(t, e, c6Cell, hostOptions{})
		h.ev.proof = "mixed routes: auth.stepUp.begin, auth.stepUp.complete and identity.stop are public-wire loopback exchanges; registry mutations and enrollment are trusted offline host operations; term start, close and reopen are owner lifecycle calls; the controls are direct labelled calls. The route column of c6-operations.json is authoritative"
		w := &c6Wrappers{accounted: map[*instrStore]int{}}
		var table []c6Row
		var controls []c6Control
		// The tables are written even when a step fails, so a RED attempt
		// keeps the accounting up to the failure.
		t.Cleanup(func() {
			h.ev.write("c6-operations.json", table)
			if controls != nil {
				h.ev.write("c6-controls.json", controls)
			}
		})

		// Composition and the term start. v1compose.New refuses a covered
		// store with plain reads and opens no transaction; Start writes the
		// journal's term entry in exactly one fenced control transaction.
		h.c6Measure(w, &table, "compose host (v1compose.New)", "owner-lifecycle", nil, nil, func() string { h.bind(); return "" })
		h.c6Measure(w, &table, "owner start (journal term entry)", "owner-lifecycle", []string{"owner.start"}, nil, func() string { h.start(); return "" })

		// The harness installation: PutIssuer x2, PutNode x3, Bind x3,
		// credential issue x3 and enrollment x2, each one protected write.
		h.c6Measure(w, &table, "registry installation (11 registry writes, 2 enrollments)", "trusted-offline", append(c6Repeat(v1compose.MethodRegistryCommit, 11), c6Repeat(v1compose.MethodPresenceCommit, 2)...), nil, func() string { h.installRegistry(); return "" })

		// Each registry mutation individually, then enrollment of a new human.
		reg := h.app.Registry()
		extra := newIssuer(t, "c6_extra_issuer", map[principal.Kind]string{principal.KindService: "ci_verifier"}, h.clock)
		h.c6Measure(w, &table, "registry PutIssuer", "trusted-offline", []string{v1compose.MethodRegistryCommit}, nil, func() string {
			if _, err := reg.PutIssuer(h.ctx, extra.Entry()); err != nil {
				t.Fatalf("PutIssuer: %v", err)
			}
			return ""
		})
		carol := &identity{label: "carol", issuer: h.people, subject: "carol@people", kind: principal.KindUser, node: nodeRef("hum-carol"), nodeType: "human"}
		h.c6Measure(w, &table, "registry PutNode", "trusted-offline", []string{v1compose.MethodRegistryCommit}, nil, func() string {
			if _, err := reg.PutNode(h.ctx, principal.Node{Ref: carol.node, Type: carol.nodeType, Status: principal.StatusActive, Fields: map[string]string{"employment": "current"}}); err != nil {
				t.Fatalf("PutNode: %v", err)
			}
			return ""
		})
		h.c6Measure(w, &table, "registry Bind", "trusted-offline", []string{v1compose.MethodRegistryCommit}, nil, func() string {
			if _, err := reg.Bind(h.ctx, carol.issuer.Name(), carol.subject, carol.kind, carol.node); err != nil {
				t.Fatalf("Bind: %v", err)
			}
			return ""
		})
		h.c6Measure(w, &table, "credential issue (Issuer.Issue -> RecordCredential)", "trusted-offline", []string{v1compose.MethodRegistryCommit}, nil, func() string {
			h.issue(carol)
			h.ids[carol.label] = carol
			return ""
		})
		h.c6Measure(w, &table, "enrollment of a new human (presence.Service.Enroll)", "trusted-offline", []string{v1compose.MethodPresenceCommit}, nil, func() string { h.enroll(carol); return "" })

		// auth.stepUp.begin and auth.stepUp.complete over the public route:
		// one protected presence write each, attributed to the request the
		// owner bound.
		aliceKey := h.keyOf("alice")
		stepUp := func(step, label string) {
			t.Helper()
			var begun beginResult
			h.c6Measure(w, &table, step+": auth.stepUp.begin", "public-http", []string{v1compose.MethodPresenceCommit}, nil, func() string {
				mark := h.record.Mark()
				request := h.c6Wire("auth.stepUp.begin", func() {
					var r reply
					begun, r = h.begin(step+"/begin", "alice", attestOperation(label), gateBinding(label))
					h.ok(step+"/begin", r)
				})
				h.requireFencedCommit(step+"/begin", mark, "auth.stepUp.begin", aliceKey)
				return request
			})
			h.c6Measure(w, &table, step+": auth.stepUp.complete", "public-http", []string{v1compose.MethodPresenceCommit}, nil, func() string {
				mark := h.record.Mark()
				request := h.c6Wire("auth.stepUp.complete", func() {
					done := h.complete(step+"/complete", "alice", begun.ChallengeID, h.assert("alice", begun.PublicKey))
					var result struct {
						State string `json:"state"`
					}
					if err := json.Unmarshal(h.ok(step+"/complete", done), &result); err != nil || result.State != "confirmed" {
						t.Fatalf("%s: complete result %s (%v)", step, done.Response, err)
					}
				})
				h.requireFencedCommit(step+"/complete", mark, "auth.stepUp.complete", aliceKey)
				return request
			})
			confirmed, generation := h.challenge(step+"/readback", begun.ChallengeID)
			if generation != 2 || confirmed.State != presence.StateConfirmed {
				t.Fatalf("%s: challenge readback generation %d state %s", step, generation, confirmed.State)
			}
		}
		stepUp("term-1", "c6-first")

		// The remaining registry mutations on the new identity.
		h.c6Measure(w, &table, "registry SetNodeStatus", "trusted-offline", []string{v1compose.MethodRegistryCommit}, nil, func() string {
			node, err := reg.SetNodeStatus(h.ctx, carol.node, principal.StatusInactive)
			if err != nil || node.Status != principal.StatusInactive {
				t.Fatalf("SetNodeStatus: %+v %v", node, err)
			}
			return ""
		})
		h.c6Measure(w, &table, "registry RevokeCredential", "trusted-offline", []string{v1compose.MethodRegistryCommit}, nil, func() string {
			cred, err := reg.RevokeCredential(h.ctx, carol.issuer.Name(), carol.credential.ID)
			if err != nil || cred.Status != principal.StatusRetired {
				t.Fatalf("RevokeCredential: %+v %v", cred, err)
			}
			return ""
		})

		// identity.stop over the public route: the journal's keyed stop
		// commit runs under the request's attribution (request and
		// connection). After the external floor append, the owner's single
		// floor sender commits the confirmation on the owner-lifetime context
		// (Storage M3's separately scheduled owner reconciler, Authority
		// section 5 item 4), so that transaction and the sender's reads carry
		// no request and no connection and run on the sender's own goroutine.
		// The confirmation is bound to this request by the fence's own order
		// and the answer's stop ID (c6StopChain), and the answer is released
		// only after it committed. Exactly those two journal publications
		// happen: the journal key's generation advances by two and nothing
		// else changes.
		h.c6Measure(w, &table, "identity.stop (journal stop commit + floor confirmation)", "public-http", []string{owner.StopMethod, "owner.confirm"}, []bool{false, true}, func() string {
			mark := h.record.Mark()
			bobKey := h.keyOf("bob")
			before := h.digest()
			journalBefore := h.c6Generation(journalKey)
			var status owner.StopStatus
			request := h.c6Wire(owner.StopMethod, func() {
				var r reply
				status, r = h.stop("stop-bob", "bob")
				h.ok("stop-bob", r)
				if status.Status != owner.StatusStopped || !status.Confirmed || status.Replayed || !c6StopID.MatchString(status.StopID) ||
					status.Term != h.term || status.Sequence != 1 || status.Chain == "" {
					t.Fatalf("stop-bob: status %+v, want the confirmed first stop (sequence 1) of term %d with a stop ID and chain", status, h.term)
				}
			})
			h.c6StopChain("stop-bob", mark, request, bobKey, status)
			after := h.nothingPublished("stop-bob", before)
			if journalAfter := h.c6Generation(journalKey); after.Journal == before.Journal || journalAfter != journalBefore+2 {
				t.Fatalf("stop-bob: journal generation %d -> %d, want the stop commit and its confirmation (+2)", journalBefore, journalAfter)
			}
			return request
		})

		// Clean owner close and cold reopen: the old wrapper sees the
		// journal's close entry (the stop is already confirmed, so reconcile
		// writes nothing); the new wrapper sees the rebuilt host's plain reads
		// and the next term's start entry.
		old := h.store
		oldCalls, oldTxs := old.mark()
		mark := h.record.Mark()
		h.reopen("cold-reopen")
		if h.store == old {
			t.Fatal("cold reopen kept the instrumented wrapper")
		}
		// The fence also commits two in-memory control transitions of its
		// own during the close (fence.BeginClose "owner.close" and fence.Close
		// "owner.closed"); they carry no request and open no store
		// transaction. The journal's close and start entries carry their
		// floor operation as the request and are the two store transactions.
		var closeKinds []string
		var journalCommits []string
		for _, event := range h.record.Since(mark) {
			if event.Source != publication.SourceFence || event.Kind != publication.EventCommitted {
				continue
			}
			closeKinds = append(closeKinds, event.Method)
			if event.Stream != "" {
				journalCommits = append(journalCommits, event.Method)
			}
		}
		if !slices.Equal(closeKinds, []string{"owner.close", "owner.close", "owner.closed", "owner.start"}) || !slices.Equal(journalCommits, []string{"owner.close", "owner.start"}) {
			t.Fatalf("cold reopen: fence committed %v (journal entries %v), want the fence close, the journal close entry, the fence closed transition, then the journal start entry", closeKinds, journalCommits)
		}
		h.ev.readback("cold-reopen", "fence commits during close and reopen", map[string]any{"committed": closeKinds, "journalEntries": journalCommits})
		h.c6Account(w, &table, "owner close (journal close entry)", "owner-lifecycle", old, oldCalls, oldTxs, c6Expect{committed: []string{"owner.close"}})
		h.c6Account(w, &table, "cold reopen: compose host + owner start (journal term entry)", "owner-lifecycle", h.store, 0, 0, c6Expect{committed: []string{"owner.start"}})
		stepUp("term-2", "c6-second")

		// Every wrapper: the table accounts for every transaction it saw, and
		// no store-level call happened inside any of them.
		for i, store := range w.stores {
			log := store.log()
			if len(log.Violations) != 0 {
				t.Fatalf("wrapper %d: store-level calls inside write transactions: %+v", i+1, log.Violations)
			}
			if len(log.Transactions) != w.accounted[store] {
				t.Fatalf("wrapper %d: %d transactions, the operation table accounts for %d", i+1, len(log.Transactions), w.accounted[store])
			}
		}
		h.ev.readback("driven-operations", "per-operation store accounting (also in c6-operations.json)", map[string]any{"operations": len(table), "wrappers": len(w.stores)})

		// Deliberate controls, on the final wrapper, accounted separately.
		final := h.store
		controls = h.c6Controls()
		log := final.log()
		if len(log.Transactions) != w.accounted[final]+5 {
			t.Fatalf("final wrapper: %d transactions, want the %d driven ones plus the baseline and four controls", len(log.Transactions), w.accounted[final])
		}
		if len(log.Violations) != len(controls) {
			t.Fatalf("final wrapper: %d violations, the controls account for %d: %+v", len(log.Violations), len(controls), log.Violations)
		}
		for i, v := range log.Violations {
			if v.Seq != controls[i].Seq || v.Op != controls[i].Op {
				t.Fatalf("final wrapper violation %d (%s seq %d) is not the control %s seq %d", i, v.Op, v.Seq, controls[i].Op, controls[i].Seq)
			}
		}
		// Every violation on the final wrapper is one of the deliberate
		// controls above; acknowledge exactly those, so the evidence still
		// fails the cell on any other.
		final.acknowledge(len(controls))
		for i, store := range w.stores[:len(w.stores)-1] {
			if v := store.log().Violations; len(v) != 0 {
				t.Fatalf("wrapper %d: violations outside the controls: %+v", i+1, v)
			}
		}
	})
}

// c6StopChain binds one identity.stop's two journal transactions to its
// request through the fence's own decision order (the Recorder's order): the
// owner's dispatch of the request with the caller's own key, the stop commit
// that installs that key's deny under the answer's stop ID and sequence, the
// one external floor append of that sequence, the owner's confirmation
// commit of that stop ID, and only then the release of the request's answer
// (stage, admit, write_begin, write_end).
func (h *host) c6StopChain(step string, mark uint64, request string, key publication.Key, status owner.StopStatus) {
	h.t.Helper()
	events := h.record.Since(mark)
	ownKey := func(e publication.Event) bool { return len(e.Keys) == 1 && e.Keys[0] == key }
	fence := func(kind, method, stream string) func(publication.Event) bool {
		return func(e publication.Event) bool {
			return e.Source == publication.SourceFence && e.Kind == kind && (method == "" || e.Method == method) && (stream == "" || e.Stream == stream)
		}
	}
	chain := []struct {
		name  string
		match func(publication.Event) bool
	}{
		{"dispatch", func(e publication.Event) bool {
			return e.Source == owner.SourceOwner && e.Kind == owner.EventDispatch && e.Method == owner.StopMethod && e.Stream == request && ownKey(e)
		}},
		{"stop commit_begin", fence(publication.EventCommitBegin, owner.StopMethod, "")},
		{"deny_installed", func(e publication.Event) bool {
			return fence(publication.EventDenyInstalled, "", status.StopID)(e) && ownKey(e) && e.Sequence == status.Sequence
		}},
		{"stop committed", fence(publication.EventCommitted, owner.StopMethod, "")},
		{"floor append", func(e publication.Event) bool {
			return e.Source == publication.SourceFloor && e.Kind == authorityfloor.KindAppend && e.Sequence == status.Sequence && e.Error == ""
		}},
		{"confirm commit_begin", fence(publication.EventCommitBegin, "owner.confirm", status.StopID)},
		{"confirm committed", fence(publication.EventCommitted, "owner.confirm", status.StopID)},
		{"answer stage", fence(publication.EventStage, "", request)},
		{"answer admit", fence(publication.EventAdmit, "", request)},
		{"answer write_begin", fence(publication.EventWriteBegin, "", request)},
		{"answer write_end", fence(publication.EventWriteEnd, "", request)},
	}
	at := -1
	seqs := map[string]uint64{}
	for _, link := range chain {
		found := -1
		for i := at + 1; i < len(events); i++ {
			if link.match(events[i]) {
				found = i
				break
			}
		}
		if found < 0 {
			h.t.Fatalf("%s: no %s after the previous link of the stop chain", step, link.name)
		}
		at = found
		seqs[link.name] = events[found].Seq
	}
	floor := 0
	for _, e := range events {
		if e.Source == publication.SourceFloor {
			floor++
		}
	}
	if floor != 1 {
		h.t.Fatalf("%s: %d floor calls, want the one append of the stop", step, floor)
	}
	h.ev.readback(step, "identity.stop chain in fence order", map[string]any{"request": request, "stopId": status.StopID, "sequence": status.Sequence, "seq": seqs})
}

// c6Control is one deliberate tripwire control and its evidence.
type c6Control struct {
	Name        string    `json:"name"`
	Seq         uint64    `json:"violationSeq"`
	Op          string    `json:"op"`
	Phase       string    `json:"phase"`
	SameRequest bool      `json:"sameRequest"`
	Error       string    `json:"error"`
	Transaction txRecord  `json:"transaction"`
	Key         string    `json:"key"`
	Generation  uint64    `json:"generationAfter"`
	FenceEvents []string  `json:"fenceEvents,omitempty"`
	Violation   storeCall `json:"violation"`
	Note        string    `json:"note"`
	Baseline    *txRecord `json:"baseline,omitempty"`
}

// c6Generation reads a checkpoint generation through the raw store handle
// (labelled readback, outside the instrumented wrapper).
func (h *host) c6Generation(key string) uint64 {
	h.t.Helper()
	checkpoints, ok := h.raw.(driver.CheckpointStore)
	if !ok {
		h.t.Fatalf("raw store %T lacks checkpoints", h.raw)
	}
	cp, err := checkpoints.LoadCheckpoint(h.ctx, key)
	if err != nil {
		h.t.Fatal(err)
	}
	return cp.Generation
}

// c6Single requires exactly one violation and exactly one ended transaction
// after a mark, the violation inside that transaction in phase, with the
// given op, and the transaction rolled back.
func (h *host) c6Single(name string, calls, txs int, op, phase string) (storeCall, txRecord) {
	h.t.Helper()
	_, violations, done := h.store.since(calls, txs)
	if len(violations) != 1 || len(done) != 1 {
		h.t.Fatalf("%s: %d violations and %d transactions, want exactly one of each: %+v %+v", name, len(violations), len(done), violations, done)
	}
	v, tx := violations[0], done[0]
	wantPhase := fmt.Sprintf("%d:%s", tx.ID, phase)
	if v.Op != op || len(v.OpenTx) != 1 || v.OpenTx[0] != tx.ID || len(v.OpenPhases) != 1 || v.OpenPhases[0] != wantPhase || !v.SameRequest {
		h.t.Fatalf("%s: violation %+v, want %s inside transaction %d in phase %s of the same request", name, v, op, tx.ID, phase)
	}
	if tx.Outcome != "rolled-back" {
		h.t.Fatalf("%s: transaction %+v was not rolled back", name, tx)
	}
	if h.store.openCount() != 0 {
		h.t.Fatalf("%s: a write transaction is still open", name)
	}
	return v, tx
}

// c6Controls runs the deliberate tripwire controls on the current wrapper:
//
//  0. baseline: the same protected write (same fence gate, same payload
//     shape) without a store call commits, so the refusals below are caused
//     by the tripwire, not by the key, payload or gate;
//  1. a Stage closure that calls Store.Meta: refused in phase "head";
//  2. a pre-COMMIT callback (bound inside the fence's acquisition) that calls
//     LoadCheckpoint: refused in phase "commit", the fence side released as
//     aborted;
//  3. the old reviewed writer shape that loads a checkpoint after Lock:
//     refused in phase "lock".
//
// Each refused write publishes nothing and leaves its key at generation 0.
func (h *host) c6Controls() []c6Control {
	h.t.Helper()
	fenceGate, err := v1compose.CommitGate(h.app.Fence(), c6ControlMethod)
	if err != nil {
		h.t.Fatal(err)
	}
	payload := []byte(`{"control":"c6"}`)
	stage := func(key string) func(context.Context, map[string]driver.Checkpoint, time.Time) (map[string][]byte, error) {
		return func(context.Context, map[string]driver.Checkpoint, time.Time) (map[string][]byte, error) {
			return map[string][]byte{key: payload}, nil
		}
	}
	var out []c6Control

	// 0. Baseline: commits, one transaction with the canonical shape.
	calls, txs := h.store.mark()
	mark := h.record.Mark()
	if _, err := principal.RunProtectedWrite(publication.WithRequest(h.ctx, "c6-control-baseline"), h.store, h.lease, h.clock.now, principal.ProtectedWrite{
		Principal: principal.HostCapability, Update: []string{c6BaselineKey}, Gate: fenceGate, Stage: stage(c6BaselineKey),
	}); err != nil {
		h.t.Fatalf("control baseline: %v", err)
	}
	_, violations, done := h.store.since(calls, txs)
	if len(violations) != 0 || len(done) != 1 || done[0].Outcome != "committed" || !slices.Equal(done[0].Phases, c6Phases) {
		h.t.Fatalf("control baseline: violations %+v transactions %+v", violations, done)
	}
	if g := h.c6Generation(c6BaselineKey); g != 1 {
		h.t.Fatalf("control baseline: generation %d, want 1", g)
	}
	if n := len(h.eventsOf(mark, publication.EventCommitted, c6ControlMethod)); n != 1 {
		h.t.Fatalf("control baseline: %d fenced commits, want 1", n)
	}
	baseline := done[0]

	// 1. A Stage closure that reads the store after Lock/Head.
	before := h.digest()
	calls, txs = h.store.mark()
	var stageErr error
	_, err = principal.RunProtectedWrite(publication.WithRequest(h.ctx, "c6-control-stage-meta"), h.store, h.lease, h.clock.now, principal.ProtectedWrite{
		Principal: principal.HostCapability, Update: []string{c6ControlKey}, Gate: fenceGate,
		Stage: func(ctx context.Context, _ map[string]driver.Checkpoint, _ time.Time) (map[string][]byte, error) {
			if _, stageErr = h.store.Meta(ctx); stageErr != nil {
				return nil, stageErr
			}
			return map[string][]byte{c6ControlKey: payload}, nil
		},
	})
	if !errors.Is(stageErr, errTripwire) || !errors.Is(err, errTripwire) {
		h.t.Fatalf("control stage-meta: Stage call error %v, write error %v; want both refused by the tripwire", stageErr, err)
	}
	v, tx := h.c6Single("control stage-meta", calls, txs, "Meta", "head")
	h.nothingPublished("control stage-meta", before)
	if g := h.c6Generation(c6ControlKey); g != 0 {
		h.t.Fatalf("control stage-meta: generation %d, want 0", g)
	}
	out = append(out, c6Control{Name: "stage closure reads Store.Meta after Lock/Head", Seq: v.Seq, Op: v.Op, Phase: "head", SameRequest: v.SameRequest,
		Error: err.Error(), Transaction: tx, Key: c6ControlKey, Generation: 0, Violation: v, Baseline: &baseline,
		Note: "RunProtectedWrite with the host fence gate; the Stage closure calls h.store.Meta inside the open transaction"})

	// 2. A pre-COMMIT callback that reads the store inside the native commit.
	// It is bound on the fence gate's commit context, so it runs after the
	// gate's Acquire took the exclusive side (callbacks chain outer first).
	before = h.digest()
	calls, txs = h.store.mark()
	mark = h.record.Mark()
	var probeErr error
	probed := false
	probeGate := func(ctx context.Context) (context.Context, func(error), error) {
		commitCtx, finish, err := fenceGate(ctx)
		if err != nil {
			return nil, nil, err
		}
		return driver.WithWorkflowScopeAuthority(commitCtx, func(ctx context.Context) error {
			probed = true
			_, probeErr = h.store.LoadCheckpoint(ctx, c6ControlKey)
			return probeErr
		}), finish, nil
	}
	_, err = principal.RunProtectedWrite(publication.WithRequest(h.ctx, "c6-control-commit-load"), h.store, h.lease, h.clock.now, principal.ProtectedWrite{
		Principal: principal.HostCapability, Update: []string{c6ControlKey}, Gate: probeGate, Stage: stage(c6ControlKey),
	})
	if !probed || !errors.Is(probeErr, errTripwire) || !errors.Is(err, errTripwire) {
		h.t.Fatalf("control commit-load: probe ran %v error %v, write error %v; want both refused by the tripwire", probed, probeErr, err)
	}
	if _, unknown := driver.Indeterminate(err); unknown {
		h.t.Fatalf("control commit-load: refused commit reported indeterminate: %v", err)
	}
	v, tx = h.c6Single("control commit-load", calls, txs, "LoadCheckpoint", "commit")
	if !slices.Equal(tx.Phases, []string{"open", "lock", "head", "commit", "commit-error"}) {
		h.t.Fatalf("control commit-load: phases %v", tx.Phases)
	}
	h.nothingPublished("control commit-load", before)
	if g := h.c6Generation(c6ControlKey); g != 0 {
		h.t.Fatalf("control commit-load: generation %d, want 0", g)
	}
	var fenceKinds []string
	for _, event := range h.record.Since(mark) {
		if event.Source == publication.SourceFence && event.Method == c6ControlMethod {
			fenceKinds = append(fenceKinds, event.Kind)
		}
	}
	if !slices.Equal(fenceKinds, []string{publication.EventCommitBegin, publication.EventAborted}) {
		h.t.Fatalf("control commit-load: fence events %v, want the exclusive acquisition then aborted", fenceKinds)
	}
	if !h.app.Fence().Serving() {
		h.t.Fatal("control commit-load: the refused commit latched the fence")
	}
	out = append(out, c6Control{Name: "pre-COMMIT callback reads LoadCheckpoint inside the native commit", Seq: v.Seq, Op: v.Op, Phase: "commit", SameRequest: v.SameRequest,
		Error: err.Error(), Transaction: tx, Key: c6ControlKey, Generation: 0, FenceEvents: fenceKinds, Violation: v,
		Note: "driver.WithWorkflowScopeAuthority bound on the fence gate's commit context; runs after gate.Acquire; the commit is refused and the fence settles aborted"})

	// 3. The old reviewed writer shape: Meta, Write, Lock, then a checkpoint
	// load inside the transaction (what RunProtectedWrite and the journal
	// now do before Write). A local writer only; production code is not
	// changed.
	before = h.digest()
	calls, txs = h.store.mark()
	err = c6LoadAfterLock(publication.WithRequest(h.ctx, "c6-control-load-after-lock"), h.store, h.lease, fenceGate, c6MutationKey, payload)
	if !errors.Is(err, errTripwire) {
		h.t.Fatalf("control load-after-lock: write error %v, want the tripwire refusal", err)
	}
	v, tx = h.c6Single("control load-after-lock", calls, txs, "LoadCheckpoint", "lock")
	h.nothingPublished("control load-after-lock", before)
	if g := h.c6Generation(c6MutationKey); g != 0 {
		h.t.Fatalf("control load-after-lock: generation %d, want 0", g)
	}
	out = append(out, c6Control{Name: "old writer shape: checkpoint load after Lock", Seq: v.Seq, Op: v.Op, Phase: "lock", SameRequest: v.SameRequest,
		Error: err.Error(), Transaction: tx, Key: c6MutationKey, Generation: 0, Violation: v,
		Note: "local test writer: Meta, Write, Lock(update fact lock), LoadCheckpoint (refused), would then Head, StageCheckpoint and CommitNoop"})

	// 4. A production writer: the principal registry's own PutIssuer, whose
	// request context carries an outer pre-COMMIT callback that reads the
	// store. Callbacks chain outer first, so the read runs inside the
	// registry's native commit before its fence gate acquires; the tripwire
	// refuses it, the commit is refused and nothing is published.
	probeIssuer := newIssuer(h.t, "c6_probe_issuer", map[principal.Kind]string{principal.KindUser: "human"}, h.clock)
	issuerKey := principal.IssuerKey(installation, probeIssuer.Name())
	before = h.digest()
	calls, txs = h.store.mark()
	mark = h.record.Mark()
	var productionProbeErr error
	productionProbed := false
	probeCtx := driver.WithWorkflowScopeAuthority(publication.WithRequest(h.ctx, "c6-control-production-writer"), func(ctx context.Context) error {
		productionProbed = true
		_, productionProbeErr = h.store.LoadCheckpoint(ctx, issuerKey)
		return productionProbeErr
	})
	_, err = h.app.Registry().PutIssuer(probeCtx, probeIssuer.Entry())
	if !productionProbed || !errors.Is(productionProbeErr, errTripwire) || !errors.Is(err, errTripwire) {
		h.t.Fatalf("control production-writer: probe ran %v error %v, PutIssuer error %v; want both refused by the tripwire", productionProbed, productionProbeErr, err)
	}
	v, tx = h.c6Single("control production-writer", calls, txs, "LoadCheckpoint", "commit")
	h.nothingPublished("control production-writer", before)
	if g := h.c6Generation(issuerKey); g != 0 {
		h.t.Fatalf("control production-writer: issuer generation %d, want 0", g)
	}
	if begun := h.eventsOf(mark, publication.EventCommitBegin, v1compose.MethodRegistryCommit); len(begun) != 0 {
		h.t.Fatalf("control production-writer: the refused commit took the exclusive side: %+v", begun)
	}
	out = append(out, c6Control{Name: "production registry writer: outer pre-COMMIT callback reads LoadCheckpoint", Seq: v.Seq, Op: v.Op, Phase: "commit", SameRequest: v.SameRequest,
		Error: err.Error(), Transaction: tx, Key: issuerKey, Generation: 0, Violation: v,
		Note: "principal.Registry.PutIssuer with driver.WithWorkflowScopeAuthority bound on the request context; refused inside the native commit before the gate acquired"})

	h.ev.readback("controls", "protected control keys after the controls", map[string]any{
		c6BaselineKey: h.c6Generation(c6BaselineKey), c6ControlKey: h.c6Generation(c6ControlKey), c6MutationKey: h.c6Generation(c6MutationKey),
		"protectedKeys": c6Filter(h.protectedKeys(), "principal/v1compose/")})
	return out
}

func c6Filter(keys map[string]string, prefix string) map[string]string {
	out := map[string]string{}
	for key, generation := range keys {
		if strings.HasPrefix(key, prefix) {
			out[key] = generation
		}
	}
	return out
}

// c6LoadAfterLock is the old reviewed writer shape kept as a mutation
// check: it loads the checkpoint after Lock, inside the write transaction.
// Under the strict wrapper the load is refused and the write rolls back.
// Were it not refused, its commit would still go through the host's fence
// gate, so the control never publishes outside the fence.
func c6LoadAfterLock(ctx context.Context, store driver.Store, lease driver.ActiveLease, gate principal.CommitGate, key string, payload []byte) error {
	meta, err := store.Meta(ctx)
	if err != nil {
		return err
	}
	lock, err := principal.FactLock(key, driver.LockUpdate)
	if err != nil {
		return err
	}
	tx, err := store.Write(ctx, lease)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Close() }()
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Lock(ctx, []driver.LockRequest{lock}); err != nil {
		return err
	}
	checkpoints, ok := store.(driver.CheckpointStore)
	if !ok {
		return driver.ErrUnsupported
	}
	cp, err := checkpoints.LoadCheckpoint(ctx, key)
	if err != nil {
		return err
	}
	if _, err := tx.Head(ctx); err != nil {
		return err
	}
	stager, okStage := tx.(driver.CheckpointWriteTx)
	committer, okCommit := tx.(driver.NoopCommitter)
	if !okStage || !okCommit {
		return driver.ErrUnsupported
	}
	if err := stager.StageCheckpoint(ctx, key, cp.Generation, payload); err != nil {
		return err
	}
	commitCtx, finish, err := gate(ctx)
	if err != nil {
		return err
	}
	_, err = committer.CommitNoop(commitCtx, driver.ChangesetHeader{Incarnation: meta.Incarnation, Kind: model.ChangesetWrite, Time: time.Now().UTC(),
		Principal: principal.HostCapability, LockKeys: []driver.LockKey{lock.Key}})
	finish(err)
	return err
}

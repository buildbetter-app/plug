package v1attest_test

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// AT4-replay-race: receipt-first replay when a request overlaps its own
// original. A lost-reply retry carries the original's principal, method,
// key and params; if the original commits while the retry is still being
// served, the retry must still get the original's answer (the original
// result bytes, or idempotency_key_reused for a changed request under the
// same key), never a refusal of the original's own effects. The writer
// reads the call's receipt first on its pinned planning snapshot, reads the
// epoch's records at their latest state while planning, and checks the
// receipt first again under its locks; these sub-cells hold the overlapping
// request inside each window with a one-shot hook and run the original
// through the public route meanwhile.

// Race windows an AT4-replay-race sub-cell can arm.
const (
	// racePeek holds the overlapping request at its first Peek of one gate
	// checkpoint key while planning: it has pinned its snapshot and found no
	// receipt there.
	racePeek = "peek"
	// raceLockPlan holds the overlapping request in its lock planning, the
	// last planning step: every check on its pinned snapshot held (an
	// expectation on the gate revision included) and it has not yet taken
	// its locks.
	raceLockPlan = "lock-plan"
)

// raceWait bounds how long a race step waits for the overlapping request.
const raceWait = 2 * time.Minute

// raceTries bounds the fresh-gate repetitions of one race scenario.
const raceTries = 3

// raceWindow is one armed window: the handler that reaches it closes
// reached and waits for resume.
type raceWindow struct {
	kind, key string
	reached   chan struct{}
	resume    chan struct{}
	once      sync.Once
}

func (w *raceWindow) release() { w.once.Do(func() { close(w.resume) }) }

// raceHooks is the AT4-replay-race fixture state (test-only, never store
// state): at most one armed, one-shot window. Unarmed, or on a nil value,
// fire does nothing.
type raceHooks struct {
	mu    sync.Mutex
	armed *raceWindow
	fired int
}

func (r *raceHooks) arm(kind, key string) *raceWindow {
	w := &raceWindow{kind: kind, key: key, reached: make(chan struct{}), resume: make(chan struct{})}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.armed = w
	return w
}

// disarm removes w if it is still armed.
func (r *raceHooks) disarm(w *raceWindow) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.armed == w {
		r.armed = nil
	}
}

func (r *raceHooks) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.fired
}

// fire holds the calling handler in the armed window when (kind, key)
// matches it, once: it signals reached and waits for resume.
func (r *raceHooks) fire(kind, key string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	w := r.armed
	if w == nil || w.kind != kind || w.key != key {
		r.mu.Unlock()
		return
	}
	r.armed = nil
	r.fired++
	r.mu.Unlock()
	close(w.reached)
	<-w.resume
}

// raceStorage is a labelled pass-through around the production checkpoint
// storage port of the AT4-replay-race host: every call is forwarded
// unchanged; a Peek of the key a sub-cell armed first waits in its window.
type raceStorage struct {
	gateattest.Storage
	races *raceHooks
}

var _ gateattest.Storage = (*raceStorage)(nil)

func (s *raceStorage) Peek(ctx context.Context, key string) (driver.Checkpoint, error) {
	s.races.fire(racePeek, key)
	return s.Storage.Peek(ctx, key)
}

type posted struct {
	r   rpcResult
	err error
}

// overlap runs one race on the public route. It arms the window (kind,
// key), sends the overlapping gate.attest request as p from a helper
// goroutine (which only posts; the exchange is recorded on the test
// goroutine) and, once that request's handler waits in the window, runs
// original on the test goroutine (the original request through the public
// route, with its own assertions), then releases the window and returns
// the overlapping exchange, recorded under step, and whether the returned
// attempt ran through the window.
//
// A retryable transient refusal (rpcResult.transient) that ends the
// overlapping request before it reached the window ran no hook; it must
// have changed nothing (complete store digests and the fence count, as in
// exchange) and is retried after attempt x 50 ms, at most
// transientAttempts times. A request that ends before the window for any
// other reason fails the sub-cell.
func (h *host) overlap(t *testing.T, step string, fx *attestFixture, kind, key string, p model.PrincipalRef, params object, original func()) (rpcResult, bool) {
	t.Helper()
	token := h.token(t, p)
	before := h.digest(t, step+"/transient-guard")
	for attempt := 1; ; attempt++ {
		id := step
		if attempt > 1 {
			id = fmt.Sprintf("%s/attempt-%d", step, attempt)
		}
		request := marshal(t, object{"jsonrpc": "2.0", "id": id, "method": gateattest.Method, "params": params})
		tickets := fx.fence.count()
		w := fx.races.arm(kind, key)
		done := make(chan posted, 1)
		go func() {
			r, err := h.rpc.post(h.ctx, token, request)
			done <- posted{r: r, err: err}
		}()
		var got posted
		reached := false
		func() {
			defer w.release()
			select {
			case <-w.reached:
				reached = true
				h.rec.readback(t, h.cell, id+"/window", "the overlapping request's handler waits in its race window", object{
					"kind": kind, "key": key, "attempt": attempt, "as": principalKey(p),
				})
				original()
			case got = <-done:
				fx.races.disarm(w)
			case <-time.After(raceWait):
				fx.races.disarm(w)
				t.Fatalf("%s: the overlapping request neither reached its race window nor finished within %s", id, raceWait)
			}
		}()
		if reached {
			select {
			case got = <-done:
			case <-time.After(raceWait):
				t.Fatalf("%s: the overlapping request did not finish within %s after its window was released", id, raceWait)
			}
		}
		if got.err != nil {
			t.Fatalf("%s: the overlapping request: %s", id, redactText(got.err.Error()))
		}
		h.rpc.record(t, h.cell, id, principalKey(p), token, gateattest.Method, got.r)
		h.rec.readback(t, h.cell, id+"/race", "overlapping request outcome", object{
			"attempt": attempt, "reached_window": reached, "http_status": got.r.Status, "code": got.r.Code, "replayed": got.r.Replayed,
			"windows_fired": fx.races.count(),
		})
		transient := got.r.transient()
		switch {
		case reached:
			return got.r, true
		case transient == "":
			t.Fatalf("%s: the overlapping request finished without reaching its race window: HTTP %d %s", id, got.r.Status, redactText(string(got.r.Response)))
		case attempt == transientAttempts:
			return got.r, false
		}
		after := h.digest(t, id+"/transient-after")
		begun := fx.fence.count() - tickets
		changed := changedTables(before, after)
		ok := before.Logical == after.Logical && before.Head == after.Head && len(changed) == 0 && begun == 0
		h.rec.readback(t, h.cell, id+"/transient", "retryable transient refusal before the race window (no hook ran); zero-write checked, then retried", object{
			"attempt": attempt, "http_status": got.r.Status, "code": transient, "zero_write": ok, "changed_tables": changed,
			"fence_admissions": begun, "backoff_ms": attempt * 50,
		})
		if !ok {
			t.Fatalf("%s: a transient %s attempt changed the store (head %d -> %d, changed %v, fence admissions %d); cause unconfirmed",
				id, transient, before.Head, after.Head, changed, begun)
		}
		time.Sleep(time.Duration(attempt) * 50 * time.Millisecond)
		before = after
	}
}

// raceScenario runs scenario on fresh gates until it observes its race.
// scenario returns true only when the overlapping request ran through its
// window but then met a retryable transient refusal, so the race was not
// observed through to its answer; that repeats the scenario on a fresh
// gate, at most raceTries times. Any other failure fails the sub-cell from
// inside scenario.
func (h *host) raceScenario(t *testing.T, step string, scenario func(t *testing.T, try int) bool) {
	t.Helper()
	for try := 1; try <= raceTries; try++ {
		if !scenario(t, try) {
			return
		}
		h.rec.readback(t, h.cell, fmt.Sprintf("%s/try-%d", step, try), "the overlapping request met a retryable transient refusal after its race window, so the race was not observed through to its answer; the scenario repeats on a fresh gate", object{
			"try": try, "max_tries": raceTries,
		})
	}
	t.Fatalf("%s: in all %d tries the overlapping request met a transient refusal after its race window; cause unconfirmed; authorization budget overrun under host load suspected", step, raceTries)
}

// at4RaceSubcells lists the AT4-replay-race sub-cells in execution and
// report order. Each runs on its own fresh gate.
func at4RaceSubcells() []string {
	return []string{"planning-identical", "planning-changed", "locked-expect-identical", "locked-expect-changed",
		"planning-group-identical", "planning-group-duplicate"}
}

// TestAT4ReplayRace is the AT4-replay-race cell. On each engine, through
// the public loopback route of the stock fixed host with the gate.attest
// extension, service:ci2's eligible ci_fail under key K settles a fresh
// gate (declined, one commit at head+1) while an overlapping request of the
// same principal under K is held in a race window:
//   - planning-identical: the identical request, held at its first Peek of
//     the epoch's decision key (it pinned its snapshot and found no receipt
//     there), gets the original result bytes with _meta.replayed instead of
//     epoch_settled;
//   - planning-changed: a changed request under K (ci_pass) held in the
//     same window gets idempotency_key_reused, as it does when sent later;
//   - locked-expect-identical: the identical request carrying an
//     expectation on the gate revision, held after its planning held (in
//     its lock planning), gets the original result bytes instead of a
//     failed expectation, because the receipt is checked first under the
//     locks;
//   - locked-expect-changed: a changed request under K (ci_pass with the
//     same expectation) held in the same window gets
//     idempotency_key_reused.
//
// The original runs while the overlapping request waits and is asserted as
// one decision commit (requireTerminalCall). The overlapping request then
// writes nothing (identical logical digest and head after it) and begins
// no fence admission; a later identical request replays the original bytes
// and a later changed one refuses idempotency_key_reused. The engine events
// reader reads the whole log with exactly one bead.updated per settled
// gate.
//
// Two more sub-cells hold the overlapping request at its first Peek of
// service:ci2's ci_result exclusive-group claim, while service:ci2's
// ci_pass under K records a pending observation (asserted with
// requirePending; no approval exists, so the gate stays pending). Planning
// has then read the decision and the tally before the original's commit
// and reads the claim and the observation after it:
//   - planning-group-identical: the identical request (lost-reply retry)
//     gets the original result bytes with _meta.replayed;
//   - planning-group-duplicate: the same statement under another key K2
//     (a duplicate vote) gets precondition_failed{duplicate_observation},
//     as the same request sent later does, and K2 keeps no receipt.
//
// In both the overlapping request writes nothing, begins no fence admission
// and publishes no event. Before the writer read the claim ahead of the
// observation, both answered internal_error (retryable false).
func TestAT4ReplayRace(t *testing.T) {
	engines(t, func(t *testing.T, e engine) {
		rec := newRecorder(t, e.name)
		const cell = "AT4-replay-race"
		rec.cell(t, cell, "gate.attest over loopback HTTP JSON-RPC through the gate.attest host extension and labelled test adapters; an overlapping request held in a race window while its original settles the gate", func(t *testing.T) {
			fx := newAttestFixture()
			fx.races = &raceHooks{}
			h, _ := newAttestHostWith(t, e, rec, cell, fx)
			key := func(label string) string { return idempotencyKey(cell + "/" + e.name + "/" + label) }
			ciFail, ciPass := gateattest.StatementCIFail, gateattest.StatementCIPass
			events, err := h.eventsDiagnostic(t, "events-before")
			if err != nil {
				t.Fatalf("events-before: the engine events reader cannot read the seeded log: %s", redactText(err.Error()))
			}

			// race runs one scenario on a fresh gate: the original (ci2's
			// ci_fail under K) settles it while the overlapping request (ci2
			// under K with overlapping params) waits in the window; check
			// asserts the overlapping answer and its later sequential twin.
			race := func(t *testing.T, step string, try int, kind string, expectGate bool, overlapping string,
				verify func(t *testing.T, step string, original, overlap rpcResult, gateID string, params object)) bool {
				suffix := fmt.Sprintf("%s-%d", step, try)
				gateID, subjectID := "review-"+suffix, "release-"+suffix
				h.seedPair(t, step+"/seed-pair", suffix)
				h.sealGate(t, step+"/seal", fx, gateID, subjectID, author(), nil)
				var err error
				if events, err = h.eventsDiagnostic(t, step+"/events-before"); err != nil {
					t.Fatalf("%s: the engine events reader failed: %s", step, redactText(err.Error()))
				}
				k := key(suffix)
				originalParams := attestParams(gateID, ciFail, k, "")
				overlapParams := attestParams(gateID, overlapping, k, "")
				if expectGate {
					expect := []object{{"ref": object{"id": gateID}, "revision": h.beads[gateID].Revision}}
					originalParams["expect"], overlapParams["expect"] = expect, expect
				}
				windowKey := actorKeyOf(ciService2())
				if kind == racePeek {
					windowKey, err = gateattest.DecisionKey(nodeRef(gateID), 1)
					check(t, err)
				}
				var original rpcResult
				var afterOriginal storeDigest
				var tickets int
				var decisionRevision uint64
				overlap, reached := h.overlap(t, step+"/overlapping", fx, kind, windowKey, ciService2(), overlapParams, func() {
					want := terminalWant{
						gate: gateID, subject: subjectID, statement: ciFail, by: ciService2(), key: k,
						outcome: gateattest.OutcomeFailure, action: gateattest.ActionRejectRelease, to: gateattest.StatusDeclined,
						fromRevision: h.beads[gateID].Revision, entries: []decisionEntry{{ciService2(), ciFail, false}},
						leaves: []gateattest.LeafResult{
							{ID: gateattest.LeafHumanApproval, Min: 1, Count: 0, Satisfied: false, Keys: []string{}},
							{ID: gateattest.LeafVerification, Min: 1, Count: 0, Satisfied: false, Keys: []string{}},
							{ID: gateattest.LeafVeto, Min: 1, Count: 1, Satisfied: true, Keys: []string{actorKeyOf(ciService2())}},
						},
						contributors: []model.PrincipalRef{},
					}
					var result gateattest.AttestResult
					result, _, original = h.requireTerminalCall(t, step+"/original", fx, want, originalParams)
					decisionRevision, err = result.Revision.Uint64()
					check(t, err)
					afterOriginal, tickets = h.digest(t, step+"/after-original"), fx.fence.count()
				})
				if !reached {
					t.Fatalf("%s: the overlapping request never ran through its race window (last answer HTTP %d %s)", step, overlap.Status, overlap.Code)
				}
				if overlap.transient() != "" {
					return true
				}
				afterOverlap := h.digest(t, step+"/after-overlapping")
				h.assertZeroWrite(t, step+"/overlapping", "a write by the overlapping request", afterOriginal, afterOverlap)
				requireNoAdmission(t, step+"/overlapping", fx, tickets)
				verify(t, step, original, overlap, gateID, overlapParams)
				events = h.requireDecisionEvent(t, step+"/events", events, decisionRevision, gateID, gateattest.StatusDeclined, ciService2())
				h.requireReceipt(t, step+"/receipt", ciService2(), k, gateID, originalParams, original.Result, decisionRevision)
				return false
			}
			replays := func(t *testing.T, step string, original, overlap rpcResult, gateID string, params object) {
				h.assertReplayBytes(t, step+"/overlapping", original, overlap)
				h.replayExpect(t, step+"/later-identical", fx, ciService2(), params, original)
			}
			reused := func(t *testing.T, step string, original, overlap rpcResult, gateID string, params object) {
				requireExactRefusal(t, step+"/overlapping", overlap, refusalWant{status: http.StatusOK, code: string(gateattest.CodeIdempotencyKeyReused)})
				h.refuse(t, fx, step+"/later-changed", refusalCase{refusalWant: refusalWant{status: http.StatusOK, code: string(gateattest.CodeIdempotencyKeyReused)},
					phase: "planning", suspect: "a write by a changed request under a used key"},
					func() rpcResult { return h.call(t, step+"/later-changed", ciService2(), gateattest.Method, params) })
			}
			scenario := func(name, kind string, expectGate bool, overlapping string, verify func(*testing.T, string, rpcResult, rpcResult, string, object)) {
				rec.subcell(t, cell, name, func(t *testing.T) {
					h.raceScenario(t, name, func(t *testing.T, try int) bool {
						return race(t, name, try, kind, expectGate, overlapping, verify)
					})
				})
			}
			scenario("planning-identical", racePeek, false, ciFail, replays)
			scenario("planning-changed", racePeek, false, ciPass, reused)
			scenario("locked-expect-identical", raceLockPlan, true, ciFail, replays)
			scenario("locked-expect-changed", raceLockPlan, true, ciPass, reused)

			// groupRace runs one group-window scenario on a fresh gate: the
			// original (ci2's ci_pass under K) records a pending observation
			// while the overlapping request of ci2 (under K, or under K2 for
			// a duplicate vote) waits at its first Peek of ci2's ci_result
			// claim.
			groupRace := func(t *testing.T, step string, try int, duplicate bool) bool {
				suffix := fmt.Sprintf("%s-%d", step, try)
				gateID, subjectID := "review-"+suffix, "release-"+suffix
				h.seedPair(t, step+"/seed-pair", suffix)
				h.sealGate(t, step+"/seal", fx, gateID, subjectID, author(), nil)
				var err error
				if events, err = h.eventsDiagnostic(t, step+"/events-before"); err != nil {
					t.Fatalf("%s: the engine events reader failed: %s", step, redactText(err.Error()))
				}
				k, overlapKey := key(suffix), key(suffix)
				if duplicate {
					overlapKey = key(suffix + "/duplicate")
				}
				originalParams := attestParams(gateID, ciPass, k, "")
				overlapParams := attestParams(gateID, ciPass, overlapKey, "")
				windowKey, err := gateattest.GroupKey(nodeRef(gateID), 1, actorKeyOf(ciService2()), gateattest.GroupCIResult)
				check(t, err)
				var original rpcResult
				var originalResult gateattest.AttestResult
				var afterOriginal storeDigest
				var tickets int
				overlap, reached := h.overlap(t, step+"/overlapping", fx, racePeek, windowKey, ciService2(), overlapParams, func() {
					originalResult, original = h.requirePending(t, step+"/original", fx, ciService2(), ciPass, originalParams,
						[]string{gateattest.LeafVerification}, false)
					afterOriginal, tickets = h.digest(t, step+"/after-original"), fx.fence.count()
				})
				if !reached {
					t.Fatalf("%s: the overlapping request never ran through its race window (last answer HTTP %d %s)", step, overlap.Status, overlap.Code)
				}
				if overlap.transient() != "" {
					return true
				}
				afterOverlap := h.digest(t, step+"/after-overlapping")
				h.assertZeroWrite(t, step+"/overlapping", "a write by the overlapping request", afterOriginal, afterOverlap)
				requireNoAdmission(t, step+"/overlapping", fx, tickets)
				if duplicate {
					want := refusalWant{status: http.StatusOK, code: string(gateattest.CodePreconditionFailed),
						details: object{"reason": string(gateattest.ReasonDuplicateObservation)}}
					requireExactRefusal(t, step+"/overlapping", overlap, want)
					h.refuse(t, fx, step+"/later-duplicate", refusalCase{refusalWant: want, phase: "planning", suspect: "a second observation of one actor and statement"},
						func() rpcResult {
							return h.call(t, step+"/later-duplicate", ciService2(), gateattest.Method, overlapParams)
						})
					if record := h.receiptReadback(t, step+"/duplicate-receipt", ciService2(), overlapKey); record != nil {
						t.Fatalf("%s: the refused duplicate vote's key holds a receipt", step)
					}
				} else {
					h.assertReplayBytes(t, step+"/overlapping", original, overlap)
					h.replayExpect(t, step+"/later-identical", fx, ciService2(), overlapParams, original)
				}
				revision, err := originalResult.Revision.Uint64()
				check(t, err)
				h.requireReceipt(t, step+"/receipt", ciService2(), k, gateID, originalParams, original.Result, revision)
				after, err := h.eventsDiagnostic(t, step+"/events")
				if err != nil {
					t.Fatalf("%s: the engine events reader failed: %s", step, redactText(err.Error()))
				}
				if len(after) != len(events) {
					t.Fatalf("%s: a pending original and its overlapping request must publish no event: %d -> %d events", step, len(events), len(after))
				}
				return false
			}
			groupScenario := func(name string, duplicate bool) {
				rec.subcell(t, cell, name, func(t *testing.T) {
					h.raceScenario(t, name, func(t *testing.T, try int) bool { return groupRace(t, name, try, duplicate) })
				})
			}
			groupScenario("planning-group-identical", false)
			groupScenario("planning-group-duplicate", true)

			final := h.digest(t, "final")
			after, err := h.eventsDiagnostic(t, "events-after")
			if err != nil {
				t.Fatalf("events-after: the engine events reader failed: %s", redactText(err.Error()))
			}
			if len(after) != len(events) {
				t.Fatalf("events-after: the overlapping requests must publish no event: %d -> %d events", len(events), len(after))
			}
			h.rec.readback(t, h.cell, "summary", "AT4 replay race outcome", object{
				"engine": e.name, "head": final.Head, "receipts": final.Receipts, "checkpoints": final.Checkpoints,
				"events": len(after), "fence_tickets": fx.fence.count(), "windows_fired": fx.races.count(),
			})
		})
	})
}

package v1compose_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/server/owner"
	"github.com/buildbetter-app/plugs/internal/server/v1compose"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// latchedHint is the hint Owner.refuse writes for publication.ErrLatched
// (internal/server/owner/release.go). Since the fence's d2248c65f the owner's
// entry check (admissionRefusal) reports ErrLatched while data admission is
// latched, so every later admission carries it.
const latchedHint = "owner admission is latched pending reconciliation"

// indeterminateHint is the hint of the owner's typed control response that
// replaces a dispatch result reporting an unresolved indeterminate commit
// (Owner.answerIndeterminate).
const indeterminateHint = "commit outcome unknown; owner admission is latched pending reconciliation; retry the same request and idempotency key after recovery"

// rpcIndeterminateHint is the RPC layer's own hint for an unknown commit
// outcome (internal/server/rpc/server.go). It is part of the buffered
// dispatch result the owner replaces, so it must never reach the wire.
const rpcIndeterminateHint = "Commit outcome is unknown. Retry the same request and idempotency key."

// gateIndeterminateReason is the reason the v1compose commit gate gives the
// fence's indeterminate event (v1compose.settle).
const gateIndeterminateReason = "protected publication outcome unknown"

// JSON-RPC codes of the closed catalog's busy and lease_not_held errors.
const (
	jsonRPCBusy         = -32016
	jsonRPCLeaseNotHeld = -32021
)

type sourceKind struct{ Source, Kind string }

func sourceKinds(events []publication.Event) []sourceKind {
	out := make([]sourceKind, 0, len(events))
	for _, event := range events {
		out = append(out, sourceKind{event.Source, event.Kind})
	}
	return out
}

func onlyKey(keys []publication.Key, key publication.Key) bool {
	return len(keys) == 1 && keys[0] == key
}

// jsonMembers returns the sorted member names of a JSON object.
func jsonMembers(t *testing.T, step string, raw json.RawMessage) []string {
	t.Helper()
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil {
		t.Fatalf("%s: not a JSON object: %v (%s)", step, err, raw)
	}
	out := make([]string, 0, len(object))
	for name := range object {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// controlShape requires the exact closed shape of an owner control response:
// a JSON-RPC error envelope with no result and no _meta, and exactly the
// wanted data members.
func controlShape(t *testing.T, step string, raw []byte, data ...string) (id json.RawMessage) {
	t.Helper()
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatalf("%s: %v", step, err)
	}
	if got := jsonMembers(t, step, raw); !reflect.DeepEqual(got, []string{"error", "id", "jsonrpc"}) {
		t.Fatalf("%s: envelope members %v, want exactly error, id and jsonrpc", step, got)
	}
	if got := jsonMembers(t, step, envelope["error"]); !reflect.DeepEqual(got, []string{"code", "data", "message"}) {
		t.Fatalf("%s: error members %v", step, got)
	}
	var failure map[string]json.RawMessage
	_ = json.Unmarshal(envelope["error"], &failure)
	sort.Strings(data)
	if got := jsonMembers(t, step, failure["data"]); !reflect.DeepEqual(got, data) {
		t.Fatalf("%s: error data members %v, want %v", step, got, data)
	}
	return envelope["id"]
}

type healthView struct {
	Status  string `json:"status"`
	Serving bool   `json:"serving"`
	Latched bool   `json:"latched"`
	Phase   string `json:"phase"`
	Term    uint64 `json:"term"`
}

func (h *host) health(step string) healthView {
	h.t.Helper()
	req, err := http.NewRequestWithContext(h.ctx, http.MethodGet, h.endpoint()+owner.HealthPath, nil)
	if err != nil {
		h.t.Fatal(err)
	}
	res, err := h.httpClient().Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	raw, err := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if err != nil || res.StatusCode != http.StatusOK {
		h.t.Fatalf("%s: health HTTP %d %s (%v)", step, res.StatusCode, raw, err)
	}
	var view healthView
	if err := json.Unmarshal(raw, &view); err != nil {
		h.t.Fatalf("%s: health %s: %v", step, raw, err)
	}
	h.ev.readback(step, "public health route", view)
	return view
}

// C3-indeterminate-latch: a forced indeterminate protected commit latches
// admission, and later admissions refuse with the typed error until the
// owner recovers.
//
// Fault injection (documented, real outcome): the instrumented store is
// armed to match exactly the write transaction whose only staged checkpoint
// is a presence challenge key (presence.KeyPrefix + "challenge/"), which is
// what auth.stepUp.begin stages. On that transaction's CommitNoop the
// wrapper runs the real native commit under the request's commit context (so
// the request's CheckCommit and the fenced gate.Acquire run inside COMMIT and
// the challenge is durably published), then returns driver.ErrIndeterminate
// instead of the commit's reply. This is a commit that published and then
// lost its reply. Nothing else is simulated: the gate classifies the error
// and its fence ticket latches admission before it yields the exclusive
// side; the RPC layer answers the unknown outcome as a busy JSON-RPC error;
// the owner's release classifies that buffered result as an unresolved
// indeterminate commit, never stages it, latches again (only the latch epoch
// advances) and writes its typed indeterminate control response instead.
//
// Because the owner's release now latches on its own, the wire answer no
// longer shows whether the protected commit itself latched. The fence trace
// does: the request's own indeterminate event, no separate latched event and
// two latch epoch advances. Those checks are load-bearing.
//
// The orphan challenge: the challenge is durable but its handle and WebAuthn
// options never reached the caller, so no client can complete it. It stays
// pending until its ExpiresAt (at most presence.MaxLifetime after issue);
// auth.stepUp.begin mints a fresh random handle on every call, so the
// caller's retry with the same idempotency key creates a new challenge and
// never resurrects the orphan.
func TestC3IndeterminateLatch(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e engine) {
		h := newHost(t, e, "C3-indeterminate-latch", hostOptions{})
		if !h.app.Fence().Serving() {
			t.Fatal("the composed host does not serve after start")
		}
		aliceKey := h.keyOf("alice")
		bobKey := h.keyOf("bob")
		ciKey := h.keyOf("ci")

		// Baseline: a ci read answers normally before the fault, so the
		// latched refusals below are caused by the latch, not by the caller.
		baseline := h.call("baseline/ci-ready", "ci", "bead.ready", map[string]any{"limit": 10})
		h.ok("baseline/ci-ready", baseline)

		// Step 1: the lost reply. alice's begin publishes its challenge and
		// the commit reports an unknown outcome.
		const lostLabel = "c3-lost"
		lostOp := attestOperation(lostLabel)
		challengePrefix := presence.KeyPrefix + "challenge/"
		before := h.digest()
		keysBefore := h.protectedKeys()
		faultsBefore := len(h.store.log().Faults)
		epochBefore := h.app.Fence().LatchEpoch()
		mark := h.record.Mark()
		calls, txs := h.store.mark()
		h.store.armIndeterminate(func(staged []string) bool {
			return len(staged) == 1 && strings.HasPrefix(staged[0], challengePrefix)
		})
		_, lost := h.begin("lost-reply/begin", "alice", lostOp, gateBinding(lostLabel))

		// Wire: the owner's typed indeterminate control answer, which replaces
		// the buffered dispatch result: HTTP 503, JSON-RPC -32016 busy,
		// retryable, the owner's hint, details exactly {"outcome":"unknown"}
		// (neither the begin call nor the lost commit carries an idempotency
		// key, so none is echoed). The handler's own answer (the RPC layer's
		// retryable busy for an unknown commit outcome, inside an HTTP 200
		// body) is never staged for release, and no byte of it, nor of the
		// published challenge, reaches the wire. The JSON-RPC id is recorded,
		// not pinned (controlID): the owner answers null today although the
		// request's id is known after dispatch.
		h.refused("lost-reply/begin", lost, http.StatusServiceUnavailable, "busy", true)
		if lost.Error.Code != jsonRPCBusy || lost.Error.Data.Hint != indeterminateHint ||
			!reflect.DeepEqual(lost.Error.Data.Details, map[string]any{"outcome": "unknown"}) {
			t.Fatalf("lost-reply/begin: code %d hint %q details %v, want %d %q {outcome: unknown}", lost.Error.Code, lost.Error.Data.Hint, lost.Error.Data.Details, jsonRPCBusy, indeterminateHint)
		}
		controlShape(t, "lost-reply/begin", lost.Response, "code", "details", "hint", "retryable", "traceId")
		lostID := h.controlID("lost-reply/begin", lost)
		for _, leak := range []string{"challengeId", "publicKey", "bindingDigest", "issuedAt", "expiresAt", rpcIndeterminateHint} {
			if strings.Contains(string(lost.Response), leak) {
				t.Fatalf("lost-reply/begin: the answer carries %q from the buffered dispatch result: %s", leak, lost.Response)
			}
		}

		// The fence latched, with the term still open.
		status := h.app.Fence().Status()
		if h.app.Fence().Serving() || !status.Latched || status.Phase != publication.PhaseOpen {
			t.Fatalf("after the lost reply: serving %v, status %+v; want an open term with admission latched", h.app.Fence().Serving(), status)
		}
		epochLatched := h.app.Fence().LatchEpoch()
		if epochLatched != epochBefore+2 {
			t.Fatalf("lost-reply: latch epoch %d -> %d, want two advances (the commit ticket's Indeterminate and the owner's release latch)", epochBefore, epochLatched)
		}

		// Trace: exactly the request's dispatch, its commit check, the
		// exclusive acquisition, the protected commit's own indeterminate
		// outcome (which latched admission before it yielded the fence), the
		// owner's indeterminate_latched, and the owner's own resolution of
		// that latch, which the owner runs before it answers (release ->
		// resolveIndeterminate): unresolved, because admission was already
		// latched by another cause (the protected commit's Indeterminate),
		// which is left to its own recovery. Nothing else is in the window:
		// no drain reopened admission (no latch_recovered).
		request, events := h.requestEvents(mark, "auth.stepUp.begin")
		order := kinds(events)
		want := []sourceKind{
			{owner.SourceOwner, owner.EventDispatch},
			{publication.SourceFence, publication.EventCommitChecked},
			{publication.SourceFence, publication.EventCommitBegin},
			{publication.SourceFence, publication.EventIndeterminate},
			{owner.SourceOwner, owner.EventIndeterminateLatched},
			{owner.SourceOwner, owner.EventIndeterminateResolved},
		}
		if got := sourceKinds(events); !reflect.DeepEqual(got, want) {
			t.Fatalf("lost-reply: request events %v, want %v", got, want)
		}
		if window := h.record.Since(mark); len(window) != len(events) {
			t.Fatalf("lost-reply: %d events in the window, %d of them the request's: %+v", len(window), len(events), window)
		}
		dispatch, checked, acquired, indeterminate, latchedEvent, resolvedEvent := events[0], events[1], events[2], events[3], events[4], events[5]
		if dispatch.Route != owner.RouteRPC || dispatch.Method != "auth.stepUp.begin" || !onlyKey(dispatch.Keys, aliceKey) || dispatch.Connection == "" {
			t.Fatalf("lost-reply: dispatch %+v", dispatch)
		}
		if checked.Term != h.term || !onlyKey(checked.Keys, aliceKey) || checked.Error != "" {
			t.Fatalf("lost-reply: commit check %+v", checked)
		}
		if acquired.Term != h.term || acquired.Method != v1compose.MethodPresenceCommit || !onlyKey(acquired.Keys, aliceKey) {
			t.Fatalf("lost-reply: exclusive acquisition %+v", acquired)
		}
		if indeterminate.Term != h.term || indeterminate.Method != v1compose.MethodPresenceCommit || !onlyKey(indeterminate.Keys, aliceKey) ||
			indeterminate.Stream != request || indeterminate.Error != gateIndeterminateReason {
			t.Fatalf("lost-reply: indeterminate %+v", indeterminate)
		}
		if latchedEvent.Route != owner.RouteRPC || latchedEvent.Connection != dispatch.Connection || latchedEvent.Stream != request ||
			latchedEvent.Method != "auth.stepUp.begin" || latchedEvent.Detail != "" || len(latchedEvent.Keys) != 0 {
			t.Fatalf("lost-reply: owner indeterminate_latched %+v", latchedEvent)
		}
		// The owner's release latch is the second advance (epochLatched); the
		// protected commit's Indeterminate raised the first, so the owner's
		// resolution names that epoch and leaves the latch in place.
		wantDetail := fmt.Sprintf("not drained: admission was already latched by another cause before latch epoch %d, left to its own recovery", epochLatched)
		if resolvedEvent.Route != owner.RouteRPC || resolvedEvent.Connection != dispatch.Connection || resolvedEvent.Stream != request ||
			resolvedEvent.Method != "auth.stepUp.begin" || resolvedEvent.Error != owner.OrdinaryUnresolved || resolvedEvent.Detail != wantDetail ||
			len(resolvedEvent.Keys) != 0 {
			t.Fatalf("lost-reply: owner indeterminate_resolved %+v, want %q with detail %q", resolvedEvent, owner.OrdinaryUnresolved, wantDetail)
		}
		if after := h.app.Fence().Status(); !after.Latched || h.app.Fence().LatchEpoch() != epochLatched {
			t.Fatalf("lost-reply: after the owner's resolution: status %+v, latch epoch %d; want admission still latched at epoch %d", after, h.app.Fence().LatchEpoch(), epochLatched)
		}
		h.ev.readback("lost-reply", "fence decisions of the lost-reply request", map[string]any{"request": request, "order": order, "events": events, "fenceStatus": status, "latchEpoch": map[string]uint64{"before": epochBefore, "after": epochLatched}})

		// Store log: exactly one write transaction in the window, the
		// request's (request and connection), staging one challenge key,
		// published with its reply lost.
		_, violations, windowTxs := h.store.since(calls, txs)
		if len(violations) != 0 {
			t.Fatalf("lost-reply: store-level calls inside a write transaction: %+v", violations)
		}
		if len(windowTxs) != 1 || windowTxs[0].Request != request || windowTxs[0].Connection != dispatch.Connection || windowTxs[0].Outcome != "published-reply-lost" ||
			!reflect.DeepEqual(windowTxs[0].Phases, []string{"open", "lock", "head", "commit"}) ||
			len(windowTxs[0].Staged) != 1 || !strings.HasPrefix(windowTxs[0].Staged[0], challengePrefix) {
			t.Fatalf("lost-reply: transactions %+v, want the request's one published-reply-lost challenge commit", windowTxs)
		}
		orphanKey := windowTxs[0].Staged[0]
		faults := h.store.log().Faults
		if len(faults) != faultsBefore+1 || !strings.Contains(faults[len(faults)-1], request) {
			t.Fatalf("lost-reply: store faults %v, want one new fault for request %s", faults, request)
		}
		h.ev.readback("lost-reply", "instrumented store transaction of the lost reply", map[string]any{"transaction": windowTxs[0], "fault": faults[len(faults)-1]})

		// The publication really happened, so the latch guards a real unknown
		// outcome and not a rollback: the graph plane, the head and the owner
		// journal are unchanged, and the protected plane gained exactly one
		// key, the staged challenge key, at generation 1, while every other
		// protected key kept its generation. The durable orphan is alice's
		// pending challenge for the lost operation.
		afterLost := h.graphUnchanged("lost-reply", before)
		if afterLost.Protected == before.Protected || afterLost.Journal != before.Journal {
			t.Fatalf("lost-reply: protected %v -> %v, journal %v -> %v; want a protected publication and no journal change", before.Protected, afterLost.Protected, before.Journal, afterLost.Journal)
		}
		keysAfter := h.protectedKeys()
		gained := keyDiff(keysBefore, keysAfter)
		if len(gained) != 1 || gained[0] != orphanKey || h.generationOf(keysAfter[orphanKey]) != 1 || len(keysAfter) != len(keysBefore)+1 {
			t.Fatalf("lost-reply: protected keys gained %v (orphan %s at generation %s)", gained, orphanKey, keysAfter[orphanKey])
		}
		for key, generation := range keysBefore {
			if h.generationOf(keysAfter[key]) != h.generationOf(generation) {
				t.Fatalf("lost-reply: protected key %s moved from generation %s to %s", key, generation, keysAfter[key])
			}
		}
		orphan := h.orphanChallenge("lost-reply/orphan", orphanKey)
		if orphan.State != presence.StatePending || orphan.Binding.IdempotencyKey != lostOp.Key || orphan.Binding.Method != lostOp.Method ||
			orphan.Binding.Person.ID != h.ids["alice"].node.ID || !orphan.ExpiresAt.After(orphan.IssuedAt) || orphan.ExpiresAt.Sub(orphan.IssuedAt) > presence.MaxLifetime {
			t.Fatalf("lost-reply: orphan challenge %+v, want alice's pending challenge for the lost operation", orphan)
		}
		// The orphan's handle never reached the caller.
		if strings.Contains(string(lost.Response), orphan.ID) || strings.Contains(string(lost.Response), strings.TrimPrefix(orphanKey, challengePrefix)) {
			t.Fatalf("lost-reply/begin: the answer discloses the orphan challenge: %s", lost.Response)
		}

		// Step 2: while latched, every admission refuses at the owner's entry
		// check (admissionRefusal reports the latch, reason "latched") with
		// the typed retryable class, the latch hint and the closed control
		// shape, and changes nothing, for any caller and any method (alice and
		// bob step-up, a ci read, alice's own identity.stop). No request
		// reaches authentication or dispatch, and the store is not touched.
		latchedMark := h.record.Mark()
		latchedCalls, latchedTxs := h.store.mark()
		type refusal struct {
			Step    string `json:"step"`
			Caller  string `json:"caller"`
			Method  string `json:"method"`
			Status  int    `json:"httpStatus"`
			JSONRPC int    `json:"jsonRpcCode"`
			Code    string `json:"code"`
			Hint    string `json:"hint"`
			ID      string `json:"id"`
		}
		var refusals []refusal
		latched := func(step, who, method string, r reply, before digest) {
			t.Helper()
			h.refused(step, r, http.StatusServiceUnavailable, "lease_not_held", true)
			if r.Error.Code != jsonRPCLeaseNotHeld || r.Error.Data.Hint != latchedHint || len(r.Error.Data.Details) != 0 {
				t.Fatalf("%s: code %d hint %q details %v, want %d %q and no details", step, r.Error.Code, r.Error.Data.Hint, r.Error.Data.Details, jsonRPCLeaseNotHeld, latchedHint)
			}
			controlShape(t, step, r.Response, "code", "hint", "retryable", "traceId")
			h.conserve(step, before)
			refusals = append(refusals, refusal{Step: step, Caller: who, Method: method, Status: r.Status, JSONRPC: r.Error.Code, Code: r.Error.Data.Code, Hint: r.Error.Data.Hint, ID: h.controlID(step, r)})
		}
		// /healthz reports the same latch without dispatch or authentication:
		// the term is open, admission is latched, the owner does not serve.
		latchedHealth := h.health("latched/health")
		if latchedHealth.Status != "ok" || latchedHealth.Serving || !latchedHealth.Latched || latchedHealth.Phase != string(publication.PhaseOpen) || latchedHealth.Term != h.term {
			t.Fatalf("latched/health: %+v, want latched, not serving, term %d open", latchedHealth, h.term)
		}
		before = h.digest()
		_, r := h.begin("latched/alice-begin", "alice", attestOperation("c3-latched-alice"), gateBinding("c3-latched-alice"))
		latched("latched/alice-begin", "alice", "auth.stepUp.begin", r, before)
		before = h.digest()
		_, r = h.begin("latched/bob-begin", "bob", attestOperation("c3-latched-bob"), gateBinding("c3-latched-bob"))
		latched("latched/bob-begin", "bob", "auth.stepUp.begin", r, before)
		before = h.digest()
		r = h.call("latched/ci-ready", "ci", "bead.ready", map[string]any{"limit": 10})
		latched("latched/ci-ready", "ci", "bead.ready", r, before)
		before = h.digest()
		_, r = h.stop("latched/alice-stop", "alice")
		latched("latched/alice-stop", "alice", owner.StopMethod, r, before)

		// The window holds exactly the four owner entry refusals, all of the
		// latch: no request reached dispatch and the fence decided nothing
		// else.
		window := h.record.Since(latchedMark)
		if len(window) != 4 {
			t.Fatalf("latched: %d events, want exactly the 4 owner entry refusals: %+v", len(window), window)
		}
		for _, event := range window {
			if event.Source != owner.SourceOwner || event.Kind != owner.EventRefusedNew || event.Route != owner.RouteRPC || event.Error != publication.Reason(publication.ErrLatched) {
				t.Fatalf("latched: event %+v, want an rpc entry refusal %q", event, publication.Reason(publication.ErrLatched))
			}
		}
		latchedStoreCalls, violations, windowTxs := h.store.since(latchedCalls, latchedTxs)
		if len(latchedStoreCalls) != 0 || len(violations) != 0 || len(windowTxs) != 0 {
			t.Fatalf("latched: store calls %+v, transactions %+v; want none", latchedStoreCalls, windowTxs)
		}
		// The refusal is admission-wide, not per credential: no stop record
		// exists for any of the refused credentials (alice's own stop was
		// itself refused), and bob and ci never touched the fault.
		for label, key := range map[string]publication.Key{"alice": aliceKey, "bob": bobKey, "ci": ciKey} {
			if _, denied := h.app.Fence().Denied(key); denied {
				t.Fatalf("latched: %s's credential is denied; the refusal must come from the latch alone", label)
			}
		}
		if h.app.Fence().Serving() {
			t.Fatal("latched: the fence serves again without recovery")
		}
		// The term is still open: the refusals come from the latch, not from
		// a closed term.
		if status := h.app.Fence().Status(); !status.Latched || status.Phase != publication.PhaseOpen {
			t.Fatalf("latched: fence status %+v, want an open term with admission latched", status)
		}
		// A refusal reads the latch and never latches again.
		if epoch := h.app.Fence().LatchEpoch(); epoch != epochLatched {
			t.Fatalf("latched: latch epoch %d -> %d; a refusal must not latch", epochLatched, epoch)
		}
		h.ev.readback("latched", "typed refusals while admission was latched", map[string]any{"refusals": refusals, "ownerEntryRefusals": len(window), "storeCalls": len(latchedStoreCalls)})

		// Step 3: recovery. The owner reads the external floor back and
		// clears the latch with its owner.recover control commit; nothing
		// durable changes, and the store sees only rolled-back, unstaged
		// transactions (readback, no write).
		before = h.digest()
		recoverMark := h.record.Mark()
		recoverCalls, recoverTxs := h.store.mark()
		if err := h.app.Recover(h.ctx); err != nil {
			t.Fatalf("recover: %v", err)
		}
		h.conserve("recover", before)
		recoverWindow := h.record.Since(recoverMark)
		wantRecover := []sourceKind{
			{publication.SourceFloor, "read"},
			{publication.SourceFence, publication.EventCommitBegin},
			{publication.SourceFence, publication.EventLatchRecovered},
			{publication.SourceFence, publication.EventCommitted},
		}
		if got := sourceKinds(recoverWindow); !reflect.DeepEqual(got, wantRecover) {
			t.Fatalf("recover: events %v, want %v", got, wantRecover)
		}
		if recoverWindow[1].Method != "owner.recover" || recoverWindow[3].Method != "owner.recover" {
			t.Fatalf("recover: control commit %+v / %+v", recoverWindow[1], recoverWindow[3])
		}
		_, violations, windowTxs = h.store.since(recoverCalls, recoverTxs)
		if len(violations) != 0 {
			t.Fatalf("recover: store-level calls inside a write transaction: %+v", violations)
		}
		for _, tx := range windowTxs {
			if tx.Outcome != "rolled-back" || len(tx.Staged) != 0 {
				t.Fatalf("recover: transaction %+v, want only rolled-back, unstaged transactions", tx)
			}
		}
		if !h.app.Fence().Serving() || h.app.Fence().Status().Latched || h.app.Fence().LatchEpoch() != epochLatched {
			t.Fatalf("recover: serving %v, status %+v, epoch %d (latched at %d)", h.app.Fence().Serving(), h.app.Fence().Status(), h.app.Fence().LatchEpoch(), epochLatched)
		}
		recoveredHealth := h.health("recover/health")
		if recoveredHealth.Status != "ok" || !recoveredHealth.Serving || recoveredHealth.Latched || recoveredHealth.Phase != string(publication.PhaseOpen) || recoveredHealth.Term != h.term {
			t.Fatalf("recover/health: %+v", recoveredHealth)
		}
		h.ev.readback("recover", "latch recovery", map[string]any{"events": recoverWindow, "transactions": windowTxs, "fenceStatus": h.app.Fence().Status()})

		// Step 4: admission is open again for every caller. alice retries the
		// lost operation with the same idempotency key, as the indeterminate
		// answer's hint asks: begin mints a fresh challenge (never the orphan)
		// and complete confirms it, both as fenced protected commits.
		before = h.digest()
		mark = h.record.Mark()
		retried, r := h.begin("recovered/alice-begin", "alice", lostOp, gateBinding(lostLabel))
		h.ok("recovered/alice-begin", r)
		afterBegin := h.graphUnchanged("recovered/alice-begin", before)
		if afterBegin.Protected == before.Protected || retried.ChallengeID == "" || retried.ChallengeID == orphan.ID {
			t.Fatalf("recovered/alice-begin: challenge %q (orphan %q), protected changed %v", retried.ChallengeID, orphan.ID, afterBegin.Protected != before.Protected)
		}
		h.requireFencedCommit("recovered/alice-begin", mark, "auth.stepUp.begin", aliceKey)
		pending, generation := h.challenge("recovered/readback-pending", retried.ChallengeID)
		if generation != 1 || pending.State != presence.StatePending {
			t.Fatalf("recovered: pending readback generation %d state %s", generation, pending.State)
		}
		mark = h.record.Mark()
		done := h.complete("recovered/alice-complete", "alice", retried.ChallengeID, h.assert("alice", retried.PublicKey))
		var completed struct {
			State string `json:"state"`
		}
		if err := json.Unmarshal(h.ok("recovered/alice-complete", done), &completed); err != nil || completed.State != "confirmed" {
			t.Fatalf("recovered/alice-complete: result %s (%v)", done.Response, err)
		}
		h.graphUnchanged("recovered/alice-complete", afterBegin)
		h.requireFencedCommit("recovered/alice-complete", mark, "auth.stepUp.complete", aliceKey)
		confirmed, generation := h.challenge("recovered/readback-confirmed", retried.ChallengeID)
		if generation != 2 || confirmed.State != presence.StateConfirmed || confirmed.Assurance == nil {
			t.Fatalf("recovered: confirmed readback generation %d state %s", generation, confirmed.State)
		}
		_, r = h.begin("recovered/bob-begin", "bob", attestOperation("c3-recovered-bob"), gateBinding("c3-recovered-bob"))
		h.ok("recovered/bob-begin", r)
		h.ok("recovered/ci-ready", h.call("recovered/ci-ready", "ci", "bead.ready", map[string]any{"limit": 10}))
		// identity.stop works again after recovery (alice's was refused while
		// latched): bob stops a fresh credential of his own, so the cell's
		// main bearers stay usable.
		h.issue(h.ids["bob"])
		stopped, r := h.stop("recovered/bob-stop", "bob")
		h.ok("recovered/bob-stop", r)
		if stopped.Status != "stopped" && stopped.Status != "stop_effective_floor_pending" {
			t.Fatalf("recovered/bob-stop: status %+v", stopped)
		}
		if stopped.Status != "stopped" {
			// The floor sender runs in the background since the fence's P-8
			// fix: settle its confirmation before more store readback, because
			// the strict tripwire is global.
			if err := h.app.Owner().Reconcile(h.ctx); err != nil {
				t.Fatalf("recovered/bob-stop: reconcile: %v", err)
			}
		}

		// The orphan from the lost reply is untouched by the recovery and the
		// retry: still pending at generation 1, with its original expiry,
		// until it expires (no client holds its handle).
		still, generation := h.challenge("recovered/orphan", orphan.ID)
		if generation != 1 || still.State != presence.StatePending || !still.ExpiresAt.Equal(orphan.ExpiresAt) {
			t.Fatalf("recovered: orphan generation %d state %s", generation, still.State)
		}
		if got := h.generationOf(h.protectedKeys()[orphanKey]); got != 1 {
			t.Fatalf("recovered: orphan key generation %d, want 1", got)
		}
		h.ev.readback("recovered", "orphan challenge after recovery (pending until it expires; its handle never reached any client over the wire)", map[string]any{
			"challengeKey": orphanKey, "generation": generation, "state": still.State, "issuedAt": still.IssuedAt, "expiresAt": still.ExpiresAt,
			"retryChallengeDiffers": retried.ChallengeID != orphan.ID, "bobStopStatus": stopped.Status})

		// Every wrapper used (the cell never reopens, so one): zero
		// store-level calls inside a write transaction across the whole cell,
		// including the fault, the refusals and the recovery, and no
		// transaction left open.
		log := h.store.log()
		if len(log.Violations) != 0 || h.store.openCount() != 0 {
			t.Fatalf("store-level calls inside write transactions: %+v (open %d)", log.Violations, h.store.openCount())
		}
		h.ev.write("c3.json", map[string]any{
			"cell": "C3-indeterminate-latch", "engine": e.name, "lostReplyRequest": request,
			"lostReplyWire": map[string]any{"httpStatus": lost.Status, "jsonRpcCode": lost.Error.Code, "code": lost.Error.Data.Code, "retryable": lost.Error.Data.Retryable,
				"hint": lost.Error.Data.Hint, "details": lost.Error.Data.Details, "id": lostID},
			"latchEpoch":      map[string]uint64{"before": epochBefore, "latched": epochLatched},
			"latchedRefusals": refusals, "orphanKey": orphanKey, "faults": log.Faults, "violations": len(log.Violations),
			"health": map[string]any{"latched": latchedHealth, "recovered": recoveredHealth},
		})
	})
}

// generationOf parses a checkpoint generation from protectedKeys readback.
// SQLite stores the generation as zero-padded decimal text and PostgreSQL as
// a number; both denote the same generation.
func (h *host) generationOf(text string) uint64 {
	h.t.Helper()
	generation, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		h.t.Fatalf("checkpoint generation %q: %v", text, err)
	}
	return generation
}

// keyDiff lists the keys of after that are absent from before, sorted.
func keyDiff(before, after map[string]string) []string {
	var out []string
	for key := range after {
		if _, ok := before[key]; !ok {
			out = append(out, key)
		}
	}
	sort.Strings(out)
	return out
}

// orphanChallenge identifies the challenge published by a lost reply. Its
// handle never reached the caller, so the record is read back from the raw
// store handle (labelled diagnostics, outside the instrumented wrapper) to
// learn the handle; the handle must derive the same key, and the record is
// then read back through the presence service.
func (h *host) orphanChallenge(step, key string) presence.Challenge {
	h.t.Helper()
	loader, ok := h.raw.(interface {
		LoadCheckpoint(context.Context, string) (driver.Checkpoint, error)
	})
	if !ok {
		h.t.Fatalf("%s: store %T cannot load checkpoints", step, h.raw)
	}
	ctx, cancel := context.WithTimeout(h.ctx, 30*time.Second)
	defer cancel()
	cp, err := loader.LoadCheckpoint(ctx, key)
	if err != nil || cp.Generation != 1 {
		h.t.Fatalf("%s: raw readback of %s: generation %d, %v", step, key, cp.Generation, err)
	}
	var stored presence.Challenge
	if err := principal.DecodeAs(cp.Payload, presence.ChallengeRecordKind, &stored); err != nil {
		h.t.Fatalf("%s: decode the orphan challenge: %v", step, err)
	}
	if presence.ChallengeKey(stored.ID) != key {
		h.t.Fatalf("%s: the stored handle does not derive key %s", step, key)
	}
	challenge, generation := h.challenge(step, stored.ID)
	if generation != 1 {
		h.t.Fatalf("%s: orphan generation %d, want 1", step, generation)
	}
	return challenge
}

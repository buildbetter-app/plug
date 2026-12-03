package v1compose_test

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/server/owner"
	"github.com/buildbetter-app/plugs/internal/server/v1compose"
)

// C2-stop-race: a keyed stop that lands between a step-up request's
// admission and its protected commit refuses that commit with nothing
// published.
//
// The race is made deterministic with the owner's AfterAdmission evidence
// hook, which runs after authentication admission (the stop-set check passed
// for the caller's key) and before dispatch, outside every lock and with no
// store transaction open. A one-shot hook matching exactly one method and
// one stop key sends a real identity.stop for that same bearer through the
// public loopback route (a separate, concurrently handled HTTP request) and
// waits for its reply. Only then does the paused step-up request dispatch.
// Nothing is injected into the writer: the step-up request runs its ordinary
// protected write, and the deny installed by the stop must refuse it at the
// native pre-COMMIT callback.
//
//   - begin: auth.stepUp.begin is refused on the wire with the owner's
//     result-free control refusal (401 unauthenticated, not retryable, the
//     owner's closed control shape with no result, hint or details; its
//     JSON-RPC id is recorded, see controlID), the trace orders begin
//     admission < stop admission <
//     deny_installed < the begin request's commit refusal < the stop guard's
//     refusal of the re-admitted bearer < the owner's refusal of the result
//     frame before staging, the begin request never takes the exclusive side,
//     never commits and its result frame never enters the fence, its
//     transaction rolls back after the failed commit, and the store digests
//     show nothing published (no new challenge key).
//   - complete: with a fresh credential, a pending challenge's completion
//     is refused the same way; the challenge stays pending at generation 1
//     and the enrolled authenticator's counter and last assertion are
//     unchanged.
//   - controls: both stopped bearers are refused at admission with no
//     durable change at all; bob begins and completes normally.
//
// Every asserted step is a loopback HTTP JSON-RPC exchange. Digests, the
// challenge and authenticator readback, the fence trace and the
// instrumented store log are labelled diagnostics.
func TestC2StopRace(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e engine) {
		h := newHost(t, e, "C2-stop-race", hostOptions{})

		// (a) The stop lands between admission and the begin's commit.
		firstToken := h.ids["alice"].token
		firstKey := h.keyOf("alice")
		label := "c2-begin"
		h.c2Race("begin-race", "auth.stepUp.begin", firstToken, firstKey, c2Expect{sequence: 1, staged: c2OneChallengeKey}, func(step string) reply {
			_, r := h.begin(step, "alice", attestOperation(label), gateBinding(label))
			return r
		}, nil)

		// (b) A fresh credential begins normally; the stop lands between
		// admission and the completion's commit.
		h.issue(h.ids["alice"])
		secondToken := h.ids["alice"].token
		secondCredentialID := h.ids["alice"].credential.ID
		secondKey := h.keyOf("alice")
		if secondKey == firstKey {
			t.Fatal("the reissued credential has the stopped key")
		}
		label = "c2-complete"
		begun, r := h.begin("complete-race/begin", "alice", attestOperation(label), gateBinding(label))
		h.ok("complete-race/begin", r)
		if pending, generation := h.challenge("complete-race/readback-pending", begun.ChallengeID); generation != 1 || pending.State != presence.StatePending {
			t.Fatalf("complete-race: pending readback generation %d state %s", generation, pending.State)
		}
		credentialID := h.ids["alice"].authenticator.CredentialID()
		authBefore, authGenBefore := h.c2Authenticator("complete-race/authenticator-before", credentialID)
		assertion := h.assert("alice", begun.PublicKey)
		completeKeys := []string{presence.AuthenticatorKey(installation, rpID, credentialID), presence.ChallengeKey(begun.ChallengeID)}
		completeExpect := c2Expect{sequence: 2, staged: func(staged []string) bool { return c2SameKeys(staged, completeKeys) }}
		h.c2Race("complete-race", "auth.stepUp.complete", secondToken, secondKey, completeExpect, func(step string) reply {
			return h.complete(step, "alice", begun.ChallengeID, assertion)
		}, func(step string) {
			pending, generation := h.challenge(step+"/readback-challenge", begun.ChallengeID)
			if generation != 1 || pending.State != presence.StatePending || pending.Assurance != nil {
				t.Fatalf("%s: the refused completion changed the challenge: generation %d state %s", step, generation, pending.State)
			}
			authAfter, authGenAfter := h.c2Authenticator(step+"/authenticator-after", credentialID)
			if authGenAfter != authGenBefore || authAfter.SignCount != authBefore.SignCount || authAfter.LastAssertionDigest != authBefore.LastAssertionDigest {
				t.Fatalf("%s: the refused completion advanced the authenticator: generation %d -> %d, counter %d -> %d",
					step, authGenBefore, authGenAfter, authBefore.SignCount, authAfter.SignCount)
			}
		})

		// (c) Controls. Both stopped bearers are refused at admission and
		// change nothing durable; bob is unaffected.
		h.c2StoppedAtAdmission("controls/stopped-first", firstToken, firstKey, "auth.stepUp.begin", beginParams(attestOperation("c2-after-stop"), gateBinding("c2-after-stop")))
		h.c2StoppedAtAdmission("controls/stopped-second", secondToken, secondKey, "auth.stepUp.complete", map[string]any{"challengeId": begun.ChallengeID, "credential": assertion})
		if pending, generation := h.challenge("controls/readback-pending", begun.ChallengeID); generation != 1 || pending.State != presence.StatePending {
			t.Fatalf("controls: pending readback generation %d state %s", generation, pending.State)
		}
		h.c2Bob("controls/bob")

		// (d) Diagnostic, not a pass criterion: can a third, unstopped
		// credential of the same human confirm the challenge begun under the
		// now-stopped credential? Complete authorizes the challenge's actor,
		// not the begin credential, so it may. The binding still names the
		// stopped begin credential, and consumption requires exact binding
		// equality, so a confirmation grants no authority while that
		// credential stays stopped. The cell records what happens and only
		// requires a typed answer.
		h.issue(h.ids["alice"])
		cross := h.complete("cross-credential/complete", "alice", begun.ChallengeID, h.assert("alice", begun.PublicKey))
		if cross.Error != nil && (cross.Error.Data.Code == "internal_error" || cross.Error.Data.Code == "") {
			t.Fatalf("cross-credential completion: untyped answer HTTP %d %s", cross.Status, cross.Response)
		}
		crossChallenge, crossGeneration := h.challenge("cross-credential/readback", begun.ChallengeID)
		h.ev.readback("cross-credential", "diagnostic: completion of a stopped credential's challenge by another credential of the same human", map[string]any{
			"httpStatus": cross.Status, "confirmed": cross.Error == nil, "challengeState": crossChallenge.State, "generation": crossGeneration,
			"bindingCredentialIsBeginCredential":      crossChallenge.Binding.CredentialID == secondCredentialID,
			"bindingCredentialIsCompletingCredential": crossChallenge.Binding.CredentialID == h.ids["alice"].credential.ID,
		})

		log := h.store.log()
		if len(log.Violations) != 0 {
			t.Fatalf("store-level calls inside write transactions: %+v", log.Violations)
		}
		h.ev.readback("store", "instrumented store summary", map[string]any{"calls": log.Calls, "transactions": len(log.Transactions), "violations": len(log.Violations)})
	})
}

// c2Stop is what the in-hook stop request got on the wire.
type c2Stop struct {
	status int
	body   []byte
	err    error
}

// c2ArmStop installs a one-shot AfterAdmission hook. It acts only for a
// single-call request of exactly method whose only bound stop key is key;
// it then sends identity.stop with token (whose stop key is key) through the
// public route and passes the reply back. The hook runs on a server
// goroutine, so it uses only goroutine-safe helpers (rawStop) and never the
// test's t. matched counts every matching admission, so a second match is
// visible to the test.
func (h *host) c2ArmStop(step, method, token string, key publication.Key) (<-chan c2Stop, *atomic.Int32) {
	out := make(chan c2Stop, 1)
	matched := &atomic.Int32{}
	h.hooks.set(func(_ context.Context, keys []publication.Key, methods []string) {
		if len(methods) != 1 || methods[0] != method || len(keys) != 1 || keys[0] != key {
			return
		}
		if matched.Add(1) != 1 {
			return
		}
		status, body, err := h.rawStop(step, "alice", token)
		out <- c2Stop{status: status, body: body, err: err}
	})
	return out, matched
}

// c2Expect is what one race pins beyond the common clause: the sequence of
// the in-hook stop (the host's stops are numbered from 1 in term order) and
// the exact protected keys the refused request staged before its commit.
type c2Expect struct {
	sequence uint64
	staged   func(staged []string) bool
}

// c2Race runs one step-up call with a stop of its own bearer landing between
// admission and commit, and proves the commit was refused with nothing
// published. check, when set, runs extra readback after the refusal.
func (h *host) c2Race(step, method, token string, key publication.Key, want c2Expect, send func(step string) reply, check func(step string)) {
	t := h.t
	t.Helper()
	before := h.digest()
	keysBefore := h.protectedKeys()
	mark := h.record.Mark()
	callMark, txMark := h.store.mark()

	stopped, matched := h.c2ArmStop(step+"/stop", method, token, key)
	r := send(step + "/call")
	h.hooks.set(nil)

	var stop c2Stop
	select {
	case stop = <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: the admission hook never sent the stop", step)
	}
	if n := matched.Load(); n != 1 {
		t.Fatalf("%s: the one-shot hook matched %d admissions, want 1", step, n)
	}

	// The stop itself succeeded through the public route.
	if stop.err != nil || stop.status != http.StatusOK {
		t.Fatalf("%s: in-hook identity.stop failed: HTTP %d (%v)", step, stop.status, stop.err)
	}
	h.credentialFree(step+"/stop", stop.body)
	var stopEnvelope struct {
		Result *owner.StopStatus `json:"result"`
		Error  *rpcError         `json:"error"`
	}
	if err := json.Unmarshal(stop.body, &stopEnvelope); err != nil || stopEnvelope.Error != nil || stopEnvelope.Result == nil {
		t.Fatalf("%s: in-hook identity.stop reply is not a stop status (%v)", step, err)
	}
	status := *stopEnvelope.Result
	if (status.Status != owner.StatusStopped && status.Status != owner.StatusFloorPending) || status.Replayed || status.Term != h.term || status.Sequence != want.sequence {
		t.Fatalf("%s: in-hook stop status %+v, want a first-time stop of term %d with sequence %d", step, status, h.term, want.sequence)
	}

	// The step-up call is refused with the exact typed class and nothing of
	// its result: the owner re-admits the request's bearer before staging the
	// result frame, and the stop guard refuses the stopped key. The answer is
	// the owner's control refusal, never the buffered dispatch result (which
	// the owner's release would write as HTTP 200): HTTP 401 unauthenticated,
	// not retryable, JSON-RPC -32001 "authentication required", in the
	// owner's closed control shape (members error, id and jsonrpc only; data
	// members code, retryable and traceId only: no result, hint or details).
	// The trace below proves which layer wrote it. The JSON-RPC id is
	// recorded, not pinned (controlID): the owner answers null today although
	// the request's id is known after dispatch.
	h.refused(step+"/call", r, http.StatusUnauthorized, "unauthenticated", false)
	controlShape(t, step+"/call", r.Response, "code", "retryable", "traceId")
	if r.Error.Code != -32001 || r.Error.Message != "authentication required" || r.Error.Data.Hint != "" || r.Error.Data.Details != nil {
		t.Fatalf("%s: the refusal is not the owner's result-free control refusal: HTTP %d %s", step, r.Status, r.Response)
	}
	controlResponseID := h.controlID(step+"/call", r)

	// Fence trace order (labelled diagnostics): the step-up request was
	// admitted and dispatched, then the stop was admitted, the deny was
	// installed, and only then did the step-up request reach its commit,
	// where the deny refused it. It never took the exclusive side or
	// committed, and its result frame was refused at the owner's re-admission
	// of its bearer, before it was staged.
	request, events := h.requestEvents(mark, method)
	order := kinds(events)
	var dispatch, stopDispatch, deny, refused publication.Event
	for _, event := range h.record.Since(mark) {
		switch {
		case event.Source == owner.SourceOwner && event.Kind == owner.EventDispatch && event.Stream == request:
			dispatch = event
		case event.Source == owner.SourceOwner && event.Kind == owner.EventDispatch && event.Method == owner.StopMethod && stopDispatch.Seq == 0:
			stopDispatch = event
		case event.Source == publication.SourceFence && event.Kind == publication.EventDenyInstalled && len(event.Keys) == 1 && event.Keys[0] == key:
			deny = event
		case event.Source == publication.SourceFence && event.Kind == publication.EventCommitRefused && event.Stream == request && refused.Seq == 0:
			refused = event
		}
	}
	if dispatch.Seq == 0 || stopDispatch.Seq == 0 || deny.Seq == 0 || refused.Seq == 0 {
		t.Fatalf("%s: missing trace events: dispatch %d, stop dispatch %d, deny %d, commit refusal %d (request order %s)",
			step, dispatch.Seq, stopDispatch.Seq, deny.Seq, refused.Seq, joined(order))
	}
	if !(dispatch.Seq < stopDispatch.Seq && stopDispatch.Seq < deny.Seq && deny.Seq < refused.Seq) {
		t.Fatalf("%s: trace order dispatch %d, stop dispatch %d, deny %d, commit refusal %d; want the stop between admission and commit",
			step, dispatch.Seq, stopDispatch.Seq, deny.Seq, refused.Seq)
	}
	if len(stopDispatch.Keys) != 1 || stopDispatch.Keys[0] != key || deny.Term != h.term || deny.Stream != status.StopID || deny.Sequence != status.Sequence {
		t.Fatalf("%s: the deny %+v is not the in-hook stop %+v", step, deny, status)
	}
	// The refusing layer is the owner's request CheckCommit: it runs first in
	// the outer-first callback chain and its intent carries no method. The
	// gate's own Acquire never ran here; its refusal of a stopped key is
	// pinned by the v1compose unit test
	// TestCommitGateRefusesAKeyStoppedBeforeCommit.
	if refused.Error != publication.Reason(publication.ErrStopped) || len(refused.Keys) != 1 || refused.Keys[0] != key || refused.Method != "" {
		t.Fatalf("%s: commit refusal %+v is not the owner's request check refusing the stopped key", step, refused)
	}
	// The request's own events are exactly its dispatch, the commit refusal
	// and the owner's refusal of its result frame: no commit check passed,
	// nothing took the exclusive side or committed, and the frame never
	// entered the fence (no stage, admit, admit_refused or write event).
	var sourced []string
	for _, event := range events {
		sourced = append(sourced, event.Source+":"+event.Kind)
	}
	if want := []string{
		owner.SourceOwner + ":" + owner.EventDispatch,
		publication.SourceFence + ":" + publication.EventCommitRefused,
		owner.SourceOwner + ":" + owner.EventCredentialRefused,
	}; !slices.Equal(sourced, want) {
		t.Fatalf("%s: request events %s, want the dispatch, the commit refusal, then the release refusal before staging", step, joined(sourced))
	}
	// The release refusal is the owner's re-admission of the request's
	// bearer (P-1): its stop guard refused the key for exactly the in-hook
	// stop record after the commit refusal, and the owner refused the
	// request's frame (route rpc, sequence 1) as stopped. The guard traces no
	// request identity, so it is bound by key, stop record and order. A
	// loaded host can turn the guard's refusal into an unavailable admission
	// once its 50 ms budget runs out; the re-admission then asks again, so
	// the guard may report up to three times (owner readmitAttempts).
	stopReason := publication.Reason(publication.ErrStopped)
	var readmit, ended publication.Event
	var guards []publication.Event
	for _, event := range h.record.Since(mark) {
		if event.Source != owner.SourceOwner || len(event.Keys) != 1 || event.Keys[0] != key {
			continue
		}
		switch event.Kind {
		case owner.EventAuthRefused:
			guards = append(guards, event)
		case owner.EventSessionEnd:
			ended = event
		case owner.EventCredentialRefused:
			if event.Stream == request {
				readmit = event
			}
		}
	}
	if readmit.Seq == 0 || readmit.Route != owner.RouteRPC || readmit.Connection != dispatch.Connection || readmit.Sequence != 1 || readmit.Error != stopReason {
		t.Fatalf("%s: release refusal %+v is not the re-admission refusing the stopped key of the request's frame", step, readmit)
	}
	if len(guards) == 0 || len(guards) > 3 {
		t.Fatalf("%s: %d stop-guard refusals of the key, want 1 to 3 for one re-admission", step, len(guards))
	}
	for _, guard := range guards {
		if guard.Stream != status.StopID || guard.Term != h.term || guard.Sequence != status.Sequence || guard.Error != stopReason ||
			!(refused.Seq < guard.Seq && guard.Seq < readmit.Seq) {
			t.Fatalf("%s: stop-guard refusal %+v is not the re-admission refusing the in-hook stop %+v between commit refusal %d and release refusal %d",
				step, guard, status, refused.Seq, readmit.Seq)
		}
	}
	if begun := h.eventsOf(mark, publication.EventCommitBegin, v1compose.MethodPresenceCommit); len(begun) != 0 {
		t.Fatalf("%s: a protected presence commit took the exclusive side: %+v", step, begun)
	}

	// Store log (labelled diagnostics): the request opened exactly one write
	// transaction, staged a protected key, failed its commit and rolled
	// back; the stop request's only transaction is its journal stop commit.
	// The floor confirmation commits on the owner's background floor sender
	// (an owner-lifetime context), so it is attributed to no request; in the
	// fence trace it is the owner.confirm control commit of the stop ID.
	_, violations, txs := h.store.since(callMark, txMark)
	if len(violations) != 0 {
		t.Fatalf("%s: store-level calls inside write transactions: %+v", step, violations)
	}
	var mine, stopTxs, unattributed []txRecord
	for _, tx := range txs {
		switch tx.Request {
		case request:
			mine = append(mine, tx)
		case stopDispatch.Stream:
			stopTxs = append(stopTxs, tx)
		case "":
			unattributed = append(unattributed, tx)
		default:
			t.Fatalf("%s: transaction %+v belongs to neither the request nor the stop", step, tx)
		}
	}
	if len(mine) != 1 || mine[0].Connection != dispatch.Connection || mine[0].Outcome != "rolled-back" ||
		!c2Contains(mine[0].Phases, "commit") || !c2Contains(mine[0].Phases, "commit-error") || !c2StagesProtected(mine[0].Staged) || !want.staged(mine[0].Staged) {
		t.Fatalf("%s: request transactions %+v, want one protected write of the race's presence keys whose commit failed and rolled back", step, mine)
	}
	if len(stopTxs) != 1 || stopTxs[0].Connection != stopDispatch.Connection || stopTxs[0].Outcome != "committed" ||
		!slices.Equal(stopTxs[0].Staged, []string{journalKey}) || c2Contains(stopTxs[0].Phases, "commit-error") {
		t.Fatalf("%s: stop transactions %+v, want exactly the journal stop commit", step, stopTxs)
	}
	for _, tx := range unattributed {
		if tx.Outcome != "committed" || !slices.Equal(tx.Staged, []string{journalKey}) {
			t.Fatalf("%s: unattributed transaction %+v is not an owner journal confirmation", step, tx)
		}
	}
	var confirms int
	for _, event := range h.record.Since(mark) {
		if event.Source == publication.SourceFence && event.Kind == publication.EventCommitted && event.Method == "owner.confirm" && event.Stream == status.StopID && event.Seq > deny.Seq {
			confirms++
		}
	}
	switch {
	case status.Status == owner.StatusStopped && (len(unattributed) != 1 || confirms != 1):
		t.Fatalf("%s: confirmed stop with %d unattributed journal transactions and %d owner.confirm commits of %s, want one each", step, len(unattributed), confirms, status.StopID)
	case len(unattributed) > 1:
		t.Fatalf("%s: %d unattributed journal transactions, want at most the one floor confirmation", step, len(unattributed))
	}

	// Store digests: nothing published. The graph, the protected records and
	// every other checkpoint are unchanged; only the owner journal changed,
	// because the stop is durable. No protected key appeared or moved.
	after := h.nothingPublished(step, before)
	if after.Journal == before.Journal {
		t.Fatalf("%s: the stop left no durable journal record", step)
	}
	keysAfter := h.protectedKeys()
	if !maps.Equal(keysBefore, keysAfter) {
		t.Fatalf("%s: protected keys changed: %d -> %d", step, len(keysBefore), len(keysAfter))
	}
	if check != nil {
		check(step)
	}
	h.ev.readback(step, "stop race: fence decisions, store transactions and digests", map[string]any{
		"request": request, "order": order,
		"seq":                map[string]uint64{"dispatch": dispatch.Seq, "stopDispatch": stopDispatch.Seq, "denyInstalled": deny.Seq, "commitRefused": refused.Seq, "releaseRefused": readmit.Seq},
		"stopGuard":          guards,
		"sessionEnd":         ended,
		"releaseRefusal":     map[string]any{"kind": readmit.Kind, "route": readmit.Route, "sequence": readmit.Sequence, "error": readmit.Error, "keys": readmit.Keys},
		"controlResponseId":  controlResponseID,
		"floorConfirmations": map[string]any{"unattributedTransactions": unattributed, "ownerConfirmCommits": confirms},
		"commitRefusal":      map[string]any{"method": refused.Method, "error": refused.Error, "keys": refused.Keys},
		"stop":               status, "requestTransactions": mine, "stopTransactions": stopTxs,
		"digestBefore": before, "digestAfter": after, "protectedKeys": len(keysAfter),
	})
}

// c2StoppedAtAdmission sends method with a stopped bearer: authentication
// admission refuses it (401 unauthenticated) before dispatch, and nothing
// durable changes, not even the owner journal.
func (h *host) c2StoppedAtAdmission(step, token string, key publication.Key, method string, params map[string]any) {
	t := h.t
	t.Helper()
	before := h.digest()
	mark := h.record.Mark()
	r := h.callToken(step, "alice", token, method, params)
	h.refused(step, r, http.StatusUnauthorized, "unauthenticated", false)
	h.conserve(step, before)
	var refusals int
	for _, event := range h.record.Since(mark) {
		if event.Source == owner.SourceOwner && event.Kind == owner.EventDispatch {
			t.Fatalf("%s: a stopped bearer reached dispatch: %+v", step, event)
		}
		if event.Source == owner.SourceOwner && event.Kind == owner.EventAuthRefused && len(event.Keys) == 1 && event.Keys[0] == key {
			refusals++
		}
	}
	if refusals == 0 {
		t.Fatalf("%s: no admission refusal of the stopped key recorded", step)
	}
	h.ev.readback(step, "stopped bearer refused at admission", map[string]any{"authRefusals": refusals})
}

// c2Bob proves an unrelated human is unaffected: bob begins and completes a
// step-up through fenced protected commits carrying bob's own key.
func (h *host) c2Bob(step string) {
	t := h.t
	t.Helper()
	bobKey := h.keyOf("bob")
	before := h.digest()
	mark := h.record.Mark()
	begun, r := h.begin(step+"/begin", "bob", attestOperation("c2-bob"), gateBinding("c2-bob"))
	h.ok(step+"/begin", r)
	h.requireFencedCommit(step+"/begin", mark, "auth.stepUp.begin", bobKey)
	mark = h.record.Mark()
	done := h.complete(step+"/complete", "bob", begun.ChallengeID, h.assert("bob", begun.PublicKey))
	var result struct {
		State string `json:"state"`
	}
	if err := json.Unmarshal(h.ok(step+"/complete", done), &result); err != nil || result.State != "confirmed" {
		t.Fatalf("%s: complete result %s (%v)", step, done.Response, err)
	}
	h.requireFencedCommit(step+"/complete", mark, "auth.stepUp.complete", bobKey)
	h.graphUnchanged(step, before)
	if confirmed, generation := h.challenge(step+"/readback-confirmed", begun.ChallengeID); generation != 2 || confirmed.State != presence.StateConfirmed {
		t.Fatalf("%s: confirmed readback generation %d state %s", step, generation, confirmed.State)
	}
}

// c2Authenticator reads an enrolled authenticator back (labelled readback
// through the presence service on the instrumented store).
func (h *host) c2Authenticator(step, credentialID string) (presence.Authenticator, uint64) {
	h.t.Helper()
	enrolled, generation, err := h.app.Presence().EnrolledAuthenticator(h.ctx, credentialID)
	if err != nil || generation == 0 {
		h.t.Fatalf("%s: authenticator readback generation %d: %v", step, generation, err)
	}
	h.ev.readback(step, "enrolled authenticator", map[string]any{"generation": generation, "signCount": enrolled.SignCount, "lastAssertionDigest": enrolled.LastAssertionDigest})
	return enrolled, generation
}

func c2StagesProtected(staged []string) bool {
	if len(staged) == 0 {
		return false
	}
	for _, key := range staged {
		if !strings.HasPrefix(key, "presence/") {
			return false
		}
	}
	return true
}

// c2OneChallengeKey is the begin race's staged set: exactly one presence
// challenge key. The new challenge's handle never reached the caller, so
// only the key's shape can be pinned; the unchanged protected keys prove it
// was never published.
func c2OneChallengeKey(staged []string) bool {
	return len(staged) == 1 && strings.HasPrefix(staged[0], presence.KeyPrefix+"challenge/")
}

// c2SameKeys reports whether staged holds exactly the want keys, in any
// order.
func c2SameKeys(staged, want []string) bool {
	got, exact := slices.Clone(staged), slices.Clone(want)
	slices.Sort(got)
	slices.Sort(exact)
	return slices.Equal(got, exact)
}

func c2Contains(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

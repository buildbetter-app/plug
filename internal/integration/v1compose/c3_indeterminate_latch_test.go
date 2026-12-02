package v1compose_test

import (
	"context"
	"encoding/json"
	"net/http"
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

// latchedReleaseHint is the hint Owner.refuse writes for publication.ErrLatched
// (internal/server/owner/release.go). Only the release path (Staged.Admit)
// reports ErrLatched; the owner's entry check reports ErrNotServing.
const latchedReleaseHint = "owner admission is latched pending reconciliation"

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
// lost its reply. Nothing else is simulated: the gate classifies the error,
// the fence latches, the step-up handler and the RPC layer answer, and the
// owner's release fence decides what reaches the wire.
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
		// latched refusal below is caused by the latch, not by the caller.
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
		mark := h.record.Mark()
		calls, txs := h.store.mark()
		h.store.armIndeterminate(func(staged []string) bool {
			return len(staged) == 1 && strings.HasPrefix(staged[0], challengePrefix)
		})
		_, lost := h.begin("lost-reply/begin", "alice", lostOp, gateBinding(lostLabel))
		// The handler's answer (the RPC layer maps an unknown commit outcome
		// to a retryable busy JSON-RPC error inside an HTTP 200 body) is
		// staged for release, but the fence latched between dispatch and
		// release, so Staged.Admit refuses with ErrLatched and the owner
		// writes its typed refusal instead: HTTP 503 lease_not_held,
		// retryable, with the latch hint. No byte of the staged body is
		// released.
		h.refused("lost-reply/begin", lost, http.StatusServiceUnavailable, "lease_not_held", true)
		if lost.Error.Data.Hint != latchedReleaseHint {
			t.Fatalf("lost-reply/begin: hint %q, want the release-path latch hint %q", lost.Error.Data.Hint, latchedReleaseHint)
		}
		if strings.Contains(string(lost.Response), "challengeId") || strings.Contains(string(lost.Response), "outcome") {
			t.Fatalf("lost-reply/begin: the refusal discloses the unreleased result: %s", lost.Response)
		}

		// The fence latched.
		status := h.app.Fence().Status()
		if h.app.Fence().Serving() || !status.Latched || status.Phase != publication.PhaseOpen {
			t.Fatalf("after the lost reply: serving %v, status %+v; want an open term with admission latched", h.app.Fence().Serving(), status)
		}

		// Fence trace of the request: its own commit check, the exclusive
		// acquisition and an indeterminate outcome for the presence commit
		// with alice's stop key, then the release staged and refused as
		// latched. Nothing committed and nothing was written for it.
		request, events := h.requestEvents(mark, "auth.stepUp.begin")
		order := kinds(events)
		if !subsequence(order, publication.EventCommitChecked, publication.EventCommitBegin, publication.EventIndeterminate, publication.EventStage, publication.EventAdmitRefused) {
			t.Fatalf("lost-reply: fence order %s", joined(order))
		}
		var indeterminate, refusedRelease []publication.Event
		for _, event := range events {
			switch event.Kind {
			case publication.EventIndeterminate:
				indeterminate = append(indeterminate, event)
			case publication.EventAdmitRefused:
				refusedRelease = append(refusedRelease, event)
			case publication.EventCommitted, publication.EventAborted, publication.EventAdmit, publication.EventWriteBegin, publication.EventWriteEnd:
				t.Fatalf("lost-reply: unexpected fence event %s for the request: %+v", event.Kind, event)
			}
		}
		if len(indeterminate) != 1 || indeterminate[0].Method != v1compose.MethodPresenceCommit || len(indeterminate[0].Keys) != 1 || indeterminate[0].Keys[0] != aliceKey || indeterminate[0].Stream != request {
			t.Fatalf("lost-reply: indeterminate events %+v, want one presence commit with alice's key", indeterminate)
		}
		if len(refusedRelease) != 1 || refusedRelease[0].Error != publication.Reason(publication.ErrLatched) {
			t.Fatalf("lost-reply: release refusals %+v, want one latched admission refusal", refusedRelease)
		}
		h.ev.readback("lost-reply", "fence decisions of the lost-reply request", map[string]any{"request": request, "order": order, "indeterminate": indeterminate[0], "releaseRefusal": refusedRelease[0], "fenceStatus": status})

		// The store log records the fault: exactly one write transaction in
		// the window, the request's, staging one challenge key, published
		// with its reply lost.
		_, violations, windowTxs := h.store.since(calls, txs)
		if len(violations) != 0 {
			t.Fatalf("lost-reply: store-level calls inside a write transaction: %+v", violations)
		}
		if len(windowTxs) != 1 || windowTxs[0].Request != request || windowTxs[0].Outcome != "published-reply-lost" ||
			len(windowTxs[0].Staged) != 1 || !strings.HasPrefix(windowTxs[0].Staged[0], challengePrefix) {
			t.Fatalf("lost-reply: transactions %+v, want the request's one published-reply-lost challenge commit", windowTxs)
		}
		orphanKey := windowTxs[0].Staged[0]
		faults := h.store.log().Faults
		if len(faults) != faultsBefore+1 || !strings.Contains(faults[len(faults)-1], request) {
			t.Fatalf("lost-reply: store faults %v, want one new fault for request %s", faults, request)
		}
		h.ev.readback("lost-reply", "instrumented store transaction of the lost reply", map[string]any{"transaction": windowTxs[0], "fault": faults[len(faults)-1]})

		// The publication really happened: the graph plane, the head and the
		// owner journal are unchanged, and the protected plane gained exactly
		// one key, the staged challenge key, at generation 1.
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

		// Step 2: while latched, every admission refuses at the owner's entry
		// check with the typed retryable class and changes nothing, for any
		// caller and any method (alice and bob step-up, a ci read, alice's
		// own identity.stop). No request reaches authentication or dispatch
		// and the store is not touched.
		latchedMark := h.record.Mark()
		latchedCalls, latchedTxs := h.store.mark()
		type refusal struct {
			Step   string `json:"step"`
			Caller string `json:"caller"`
			Method string `json:"method"`
			Status int    `json:"httpStatus"`
			Code   string `json:"code"`
			Hint   string `json:"hint"`
		}
		var refusals []refusal
		latched := func(step, who, method string, r reply, before digest) {
			t.Helper()
			h.refused(step, r, http.StatusServiceUnavailable, "lease_not_held", true)
			h.conserve(step, before)
			refusals = append(refusals, refusal{Step: step, Caller: who, Method: method, Status: r.Status, Code: r.Error.Data.Code, Hint: r.Error.Data.Hint})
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

		var entryRefusals int
		for _, event := range h.record.Since(latchedMark) {
			switch {
			case event.Source == owner.SourceOwner && event.Kind == owner.EventRefusedNew:
				if event.Error != publication.Reason(publication.ErrNotServing) {
					t.Fatalf("latched: entry refusal %+v", event)
				}
				entryRefusals++
			case event.Source == owner.SourceOwner && event.Kind == owner.EventDispatch:
				t.Fatalf("latched: a request reached dispatch while admission was latched: %+v", event)
			case event.Source == publication.SourceFence:
				t.Fatalf("latched: fence activity while admission was latched: %+v", event)
			}
		}
		if entryRefusals != 4 {
			t.Fatalf("latched: %d owner entry refusals, want 4", entryRefusals)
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
		// The term is still open: the refusals come from the latch, not
		// from a closed term.
		if status := h.app.Fence().Status(); !status.Latched || status.Phase != publication.PhaseOpen {
			t.Fatalf("latched: fence status %+v, want an open term with admission latched", status)
		}
		h.ev.readback("latched", "typed refusals while admission was latched", map[string]any{"refusals": refusals, "ownerEntryRefusals": entryRefusals, "storeCalls": len(latchedStoreCalls)})

		// Step 3: recovery. The owner reads the journal and the floor back
		// and clears the latch; nothing durable changes.
		before = h.digest()
		recoverMark := h.record.Mark()
		if err := h.app.Recover(h.ctx); err != nil {
			t.Fatalf("recover: %v", err)
		}
		h.conserve("recover", before)
		recovered := h.eventsOf(recoverMark, publication.EventLatchRecovered, "")
		if !h.app.Fence().Serving() || len(recovered) != 1 || h.app.Fence().Status().Latched {
			t.Fatalf("recover: serving %v, latch_recovered events %d, status %+v", h.app.Fence().Serving(), len(recovered), h.app.Fence().Status())
		}
		h.ev.readback("recover", "latch recovery", map[string]any{"event": recovered[0], "fenceStatus": h.app.Fence().Status()})

		// Step 4: admission is open again for every caller. alice retries the
		// lost operation with the same idempotency key (the refusal was
		// retryable): begin mints a fresh challenge and complete confirms it.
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
		// identity.stop works again after recovery: bob stops a fresh
		// credential of his own, so the cell's main bearers stay usable.
		h.issue(h.ids["bob"])
		stopped, r := h.stop("recovered/bob-stop", "bob")
		h.ok("recovered/bob-stop", r)
		if stopped.Status != "stopped" && stopped.Status != "stop_effective_floor_pending" {
			t.Fatalf("recovered/bob-stop: status %+v", stopped)
		}

		// The orphan from the lost reply is untouched: still pending at
		// generation 1, until it expires.
		still, generation := h.challenge("recovered/orphan", orphan.ID)
		if generation != 1 || still.State != presence.StatePending || !still.ExpiresAt.Equal(orphan.ExpiresAt) {
			t.Fatalf("recovered: orphan generation %d state %s", generation, still.State)
		}
		if got := h.generationOf(h.protectedKeys()[orphanKey]); got != 1 {
			t.Fatalf("recovered: orphan key generation %d, want 1", got)
		}
		h.ev.readback("recovered", "orphan challenge after recovery (pending until it expires; its handle never reached any client over the wire)", map[string]any{
			"challengeKey": orphanKey, "generation": generation, "state": still.State, "issuedAt": still.IssuedAt, "expiresAt": still.ExpiresAt,
			"retryChallengeDiffers": retried.ChallengeID != orphan.ID})

		// Every wrapper used: zero store-level calls inside a write
		// transaction, no transaction left open.
		log := h.store.log()
		if len(log.Violations) != 0 || h.store.openCount() != 0 {
			t.Fatalf("store-level calls inside write transactions: %+v (open %d)", log.Violations, h.store.openCount())
		}
		h.ev.write("c3.json", map[string]any{
			"cell": "C3-indeterminate-latch", "engine": e.name, "lostReplyRequest": request,
			"lostReplyWire":   map[string]any{"httpStatus": lost.Status, "code": lost.Error.Data.Code, "retryable": lost.Error.Data.Retryable, "hint": lost.Error.Data.Hint},
			"latchedRefusals": refusals, "orphanKey": orphanKey, "faults": log.Faults, "violations": len(log.Violations),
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

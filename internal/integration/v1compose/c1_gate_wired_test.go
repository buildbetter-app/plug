package v1compose_test

import (
	"encoding/json"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/server/v1compose"
)

// C1-gate-wired: auth.stepUp.begin and auth.stepUp.complete succeed through
// the public route of the fenced owner host with the protected commit gate
// wired. Every protected commit (the registry installation, enrollment,
// challenge issue and confirmation) takes the fence's exclusive side inside
// the native commit, after the request's own commit check, with the
// request's stop key and identity in its intent. A cold reopen rebinds the
// gate to the next term's fence.
func TestC1GateWired(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e engine) {
		h := newBareHost(t, e, "C1-gate-wired", hostOptions{})
		h.bind()
		h.start()
		setup := h.record.Mark()
		h.installRegistry()
		// The trusted offline installation: every registry write and every
		// enrollment was one fenced protected commit.
		registryBegun := len(h.eventsOf(setup, publication.EventCommitBegin, v1compose.MethodRegistryCommit))
		presenceBegun := len(h.eventsOf(setup, publication.EventCommitBegin, v1compose.MethodPresenceCommit))
		committed := len(h.eventsOf(setup, publication.EventCommitted, ""))
		// PutIssuer x2, PutNode x3, Bind x3, credential issue x3; enrollment x2.
		if registryBegun != 11 || presenceBegun != 2 || committed != registryBegun+presenceBegun {
			t.Fatalf("installation commits: registry %d, presence %d, committed %d", registryBegun, presenceBegun, committed)
		}
		h.ev.readback("installation", "fenced protected commits during installation", map[string]any{
			"registryCommitBegin": registryBegun, "presenceCommitBegin": presenceBegun, "committed": committed})

		aliceKey := publication.CredentialKey(h.ids["alice"].token)
		confirm := func(step string, label string) beginResult {
			t.Helper()
			before := h.digest()
			mark := h.record.Mark()
			begun, r := h.begin(step+"/begin", "alice", attestOperation(label), gateBinding(label))
			h.ok(step+"/begin", r)
			afterBegin := h.graphUnchanged(step+"/begin", before)
			if afterBegin.Protected == before.Protected {
				t.Fatalf("%s: begin did not persist a protected challenge", step)
			}
			h.requireFencedCommit(step+"/begin", mark, "auth.stepUp.begin", aliceKey)
			pending, generation := h.challenge(step+"/readback-pending", begun.ChallengeID)
			if generation != 1 || pending.State != presence.StatePending {
				t.Fatalf("%s: pending readback generation %d state %s", step, generation, pending.State)
			}
			mark = h.record.Mark()
			done := h.complete(step+"/complete", "alice", begun.ChallengeID, h.assert("alice", begun.PublicKey))
			var result struct {
				State string `json:"state"`
			}
			if err := json.Unmarshal(h.ok(step+"/complete", done), &result); err != nil || result.State != "confirmed" {
				t.Fatalf("%s: complete result %s (%v)", step, done.Response, err)
			}
			h.graphUnchanged(step+"/complete", afterBegin)
			h.requireFencedCommit(step+"/complete", mark, "auth.stepUp.complete", aliceKey)
			confirmed, generation := h.challenge(step+"/readback-confirmed", begun.ChallengeID)
			if generation != 2 || confirmed.State != presence.StateConfirmed || confirmed.Assurance == nil {
				t.Fatalf("%s: confirmed readback generation %d state %s", step, generation, confirmed.State)
			}
			return begun
		}
		first := confirm("term-1", "c1-first")

		stats := h.app.Fence().Stats()
		if stats.MaxExclusiveHold <= 0 {
			t.Fatalf("fence stats show no exclusive hold: %+v", stats)
		}
		h.ev.readback("fence-stats", "fence counters after term 1", stats)

		// Cold reopen: clean close, new store handle and lease, a new host from
		// the same composition, the next term. The confirmed challenge persists
		// and the rebuilt gate is bound to the new fence.
		h.reopen("cold-reopen")
		if h.term != 2 {
			t.Fatalf("reopened term %d, want 2", h.term)
		}
		persisted, generation := h.challenge("reopen/readback-first", first.ChallengeID)
		if generation != 2 || persisted.State != presence.StateConfirmed {
			t.Fatalf("after reopen: generation %d state %s", generation, persisted.State)
		}
		confirm("term-2", "c1-second")

		// Both wrappers (term 1 with the installation, the term-1 step-up and
		// the Close journal write; term 2 after the reopen) are checked.
		if wrappers := h.ev.wrappers(); len(wrappers) != 2 {
			t.Fatalf("expected two store wrappers across the reopen, got %d", len(wrappers))
		}
		h.requireNoViolations()
	})
}

// requireFencedCommit requires that the request's protected commit ran its
// own commit check and then took the exclusive side with the request's
// identity and stop key, and committed.
func (h *host) requireFencedCommit(step string, mark uint64, method string, key publication.Key) {
	h.t.Helper()
	request, events := h.requestEvents(mark, method)
	order := kinds(events)
	if !subsequence(order, publication.EventCommitChecked, publication.EventCommitBegin, publication.EventCommitted) {
		h.t.Fatalf("%s: fence order %s, want the request check, the exclusive acquisition, then the commit", step, joined(order))
	}
	var begin publication.Event
	for _, event := range events {
		if event.Kind == publication.EventCommitBegin {
			begin = event
		}
	}
	if begin.Method != v1compose.MethodPresenceCommit || len(begin.Keys) != 1 || begin.Keys[0] != key {
		h.t.Fatalf("%s: commit intent %+v lacks the request's stop key", step, begin)
	}
	h.ev.readback(step, "fence decisions of the request", map[string]any{"request": request, "order": order, "intent": map[string]any{"method": begin.Method, "keys": begin.Keys, "waitNanos": begin.WaitNanos}})
}

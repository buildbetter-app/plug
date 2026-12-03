package v1presence_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// effectMode selects how the test-only consuming effect finishes its write.
type effectMode int

const (
	effectCommit effectMode = iota
	effectRollback
	effectFailCommit
	effectDryRun
)

const effectKind = "v1presence.effect"

// wantBinding rebuilds the binding a protected writer derives from the
// actual request and the authenticated caller, exactly as the gate writer
// will: request digests from the params bytes, the caller from the protected
// registry through the issuer-verified credential.
func (h *host) wantBinding(who string, op operation, gate map[string]any) presence.Binding {
	h.t.Helper()
	id := h.ids[who]
	raw, err := json.Marshal(op.Params)
	if err != nil {
		h.t.Fatal(err)
	}
	paramsDigest, expectDigest, err := presence.RequestDigests(raw)
	if err != nil {
		h.t.Fatal(err)
	}
	caller, err := h.registry.Resolve(h.ctx, principal.Verified{Issuer: id.issuer.Name(), CredentialID: id.credential.ID,
		Subject: id.subject, Kind: id.kind, ExpiresAt: id.credential.ExpiresAt}, h.clock.now())
	if err != nil {
		h.t.Fatal(err)
	}
	meta := h.meta()
	want := presence.Binding{
		Store: string(meta.StoreID), Incarnation: meta.Incarnation, Installation: installation,
		Method: op.Method, ParamsDigest: paramsDigest, ExpectDigest: expectDigest, IdempotencyKey: op.Key,
		Actor: caller.Actor, Person: caller.Principal, Issuer: caller.Issuer, Subject: caller.Subject,
		CredentialID: caller.CredentialID, CredentialGeneration: caller.CredentialGeneration,
		BindingGeneration: caller.BindingGeneration, IssuerGeneration: caller.IssuerGeneration,
	}
	if gate != nil {
		var g presence.GateBinding
		raw, _ := json.Marshal(gate)
		if err := json.Unmarshal(raw, &g); err != nil {
			h.t.Fatal(err)
		}
		want.Gate = &g
	}
	return want
}

// consumeEffect is the test-only consuming effect: a protected-request shaped
// write that parses the humanPresence carrier, plans the consumption before
// opening its transaction (no store read happens after Lock/Head), joins the
// plan's lock requests to its own single lock set, consumes inside its real
// driver.WriteTx and commits one graph changeset (a test record) together
// with the staged consumed mark. It goes through exactly the Seam the
// wave-2 gate writer calls.
func (h *host) consumeEffect(step string, carrier json.RawMessage, want presence.Binding, mode effectMode) (presence.Consumption, error) {
	h.t.Helper()
	return h.consumeEffectBetween(step, carrier, want, mode, nil)
}

// consumeEffectBetween runs between after Plan and before the transaction
// opens, to model a concurrent change the planned guards must catch.
func (h *host) consumeEffectBetween(step string, carrier json.RawMessage, want presence.Binding, mode effectMode, between func()) (presence.Consumption, error) {
	h.t.Helper()
	seam := h.ext.Seam()
	c, err := presence.RequireCarrier(carrier)
	if err != nil {
		return presence.Consumption{}, err
	}
	effectRef := model.RefByKey(fmt.Sprintf("v1presence-test/effect/%s/%d", step, time.Now().UnixNano()))
	plan, err := seam.Plan(h.ctx, c.ChallengeID, want)
	if err != nil {
		return presence.Consumption{}, err
	}
	if between != nil {
		between()
	}
	ref := effectRef
	locks, err := principal.MergeLocks(plan.LockRequests(), []driver.LockRequest{{Key: driver.LockKey{Kind: driver.LockRecord, Ref: &ref}, Mode: driver.LockUpdate}})
	if err != nil {
		h.t.Fatal(err)
	}
	meta := h.meta()
	tx, err := h.store.Write(h.ctx, h.lease)
	if err != nil {
		h.t.Fatal(err)
	}
	defer tx.Close()
	defer tx.Rollback(context.Background())
	states, err := tx.Lock(h.ctx, locks)
	if err != nil {
		h.t.Fatal(err)
	}
	var effectState driver.LockState
	for _, s := range states {
		if s.Key.Kind == driver.LockRecord {
			effectState = s
		}
	}
	if _, err := tx.Head(h.ctx); err != nil {
		h.t.Fatal(err)
	}
	if mode == effectDryRun {
		return seam.Check(h.ctx, tx, plan)
	}
	consumption, err := seam.Consume(h.ctx, tx, plan)
	if err != nil {
		return presence.Consumption{}, err
	}
	body, err := json.Marshal(map[string]any{"challengeId": c.ChallengeID, "bindingDigest": consumption.BindingDigest, "assertionDigest": consumption.Assurance.AssertionDigest})
	if err != nil {
		h.t.Fatal(err)
	}
	if err := tx.Put(h.ctx, driver.Record{Ref: effectRef, Kind: effectKind, Body: body}); err != nil {
		h.t.Fatal(err)
	}
	if mode == effectRollback {
		if err := tx.Rollback(h.ctx); err != nil {
			h.t.Fatal(err)
		}
		return consumption, nil
	}
	from := effectState.Revision
	if mode == effectFailCommit {
		// A write that fails at commit: its change claims a stale base.
		from = model.Natural64(999999)
	}
	keys := make([]driver.LockKey, 0, len(locks))
	for _, l := range locks {
		keys = append(keys, l.Key)
	}
	changeset, err := tx.Commit(h.ctx, driver.ChangesetHeader{
		Incarnation: meta.Incarnation, Kind: model.ChangesetWrite, Time: h.clock.now(), Principal: want.Actor,
		Changes:  []model.ChangeRecord{{Ref: effectRef, Op: model.OpCreate, FromRevision: from, ChangedPaths: []string{}}},
		LockKeys: keys,
	})
	if err != nil {
		return consumption, err
	}
	h.ev.readback(step, "in-process production seam consumption committed in a real driver.WriteTx (test-only consuming effect, brief item 5)", map[string]any{"revision": changeset.Revision.String(), "effect": effectRef.Key, "changes": changeset.Changes})
	return consumption, nil
}

// consumeConcurrent is a goroutine-safe protected write (no t.Fatal): lock
// the seam's set, consume and publish with a no-op commit.
func (h *host) consumeConcurrent(challengeID string, want presence.Binding) error {
	seam := h.ext.Seam()
	plan, err := seam.Plan(h.ctx, challengeID, want)
	if err != nil {
		return err
	}
	locks := plan.LockRequests()
	meta, err := h.store.Meta(h.ctx)
	if err != nil {
		return err
	}
	tx, err := h.store.Write(h.ctx, h.lease)
	if err != nil {
		return err
	}
	defer tx.Close()
	defer tx.Rollback(context.Background())
	if _, err := tx.Lock(h.ctx, locks); err != nil {
		return err
	}
	if _, err := tx.Head(h.ctx); err != nil {
		return err
	}
	if _, err := seam.Consume(h.ctx, tx, plan); err != nil {
		return err
	}
	keys := make([]driver.LockKey, 0, len(locks))
	for _, l := range locks {
		keys = append(keys, l.Key)
	}
	_, err = tx.(driver.NoopCommitter).CommitNoop(h.ctx, driver.ChangesetHeader{Incarnation: meta.Incarnation, Kind: model.ChangesetWrite,
		Time: h.clock.now(), Principal: want.Actor, LockKeys: keys})
	return err
}

func carrierFor(id string) json.RawMessage {
	raw, _ := json.Marshal(map[string]any{"mode": presence.ModeVerifiedOperation, "challengeId": id})
	return raw
}

func (h *host) refusedLocal(step string, err error, class presence.Class, reason string) {
	h.t.Helper()
	gotClass, gotReason, ok := presence.RefusalOf(err)
	if !ok || gotClass != class || gotReason != reason {
		h.t.Fatalf("%s: want human_presence_required %s/%s, got %v (%s/%s)", step, class, reason, err, gotClass, gotReason)
	}
	h.ev.readback(step, "in-process production seam refusal (test-only consuming effect, brief item 5)", map[string]any{"code": presence.CodeHumanPresenceRequired, "class": gotClass, "reason": gotReason})
}

func (h *host) requireState(step, id string, state presence.State) presence.Challenge {
	h.t.Helper()
	c, _ := h.challenge(step, id)
	if c.State != state {
		h.t.Fatalf("%s: challenge state %s, want %s", step, c.State, state)
	}
	return c
}

// P5-consume: consumption inside a real write transaction commits once; a
// second consumption refuses; mismatched request, actor and generation refuse;
// expiry refuses; rollback and a failed commit leave the challenge usable;
// dry run consumes nothing; cold reopen reads back the consumed state.
func TestP5Consume(t *testing.T) {
	engines(t, func(t *testing.T, e engine) {
		h := newHost(t, e, "P5-consume")
		h.ev.proof = "public-wire for auth.stepUp.begin/complete and every refusal of the verifier callback; consumption runs the production presence.Seam in-process inside real driver.WriteTx transactions on the host's own store (brief item 5 test-only consuming effect; the public consuming route is wave-2 gate.attest)"
		op := attestOperation("p5")
		gate := gateBinding("p5")
		want := h.wantBinding("alice", op, gate)

		// A fresh protected request without a confirmed challenge.
		before := h.digest()
		_, err := h.consumeEffect("no-carrier", nil, want, effectCommit)
		h.refusedLocal("no-carrier", err, presence.ClassRequired, "carrier_absent")
		h.conserve("no-carrier", before)
		pending, r := h.begin("begin-unconfirmed", "alice", op, gate)
		h.ok("begin-unconfirmed", r)
		before = h.digest()
		_, err = h.consumeEffect("unconfirmed", carrierFor(pending.ChallengeID), want, effectCommit)
		h.refusedLocal("unconfirmed", err, presence.ClassRequired, "challenge_unconfirmed")
		h.conserve("unconfirmed", before)
		_, err = h.consumeEffect("unknown", carrierFor("unknownChallengeHandle0123456789"), want, effectCommit)
		h.refusedLocal("unknown", err, presence.ClassMissing, "challenge_unknown")
		h.conserve("unknown", before)

		begun := h.confirmed("confirm", "alice", op, gate)
		id := begun.ChallengeID
		carrier := carrierFor(id)

		// Dry run consumes nothing.
		before = h.digest()
		dry, err := h.consumeEffect("dry-run", carrier, want, effectDryRun)
		if err != nil || !dry.DryRun {
			t.Fatalf("dry run: %+v %v", dry, err)
		}
		h.conserve("dry-run", before)
		h.requireState("dry-run-readback", id, presence.StateConfirmed)

		// Rollback and a failed commit leave the same challenge usable.
		if _, err := h.consumeEffect("rollback", carrier, want, effectRollback); err != nil {
			t.Fatal(err)
		}
		h.conserve("rollback", before)
		h.requireState("rollback-readback", id, presence.StateConfirmed)
		_, err = h.consumeEffect("failed-commit", carrier, want, effectFailCommit)
		if err == nil || !errors.Is(err, driver.ErrConflict) {
			t.Fatalf("failed commit: %v", err)
		}
		h.conserve("failed-commit", before)
		h.requireState("failed-commit-readback", id, presence.StateConfirmed)

		// Mismatched request, actor and generation refuse with no write.
		for _, c := range []struct {
			step   string
			mutate func(*presence.Binding)
			reason string
		}{
			{"mismatch-params", func(b *presence.Binding) { b.ParamsDigest = "0" + b.ParamsDigest[1:] }, "request_mismatch"},
			{"mismatch-key", func(b *presence.Binding) { b.IdempotencyKey = idemKey("another-key") }, "request_mismatch"},
			{"mismatch-method", func(b *presence.Binding) { b.Method = "gate.approve" }, "request_mismatch"},
			{"mismatch-gate", func(b *presence.Binding) { g := *b.Gate; g.Epoch = 2; b.Gate = &g }, "request_mismatch"},
			{"mismatch-generation", func(b *presence.Binding) { b.CredentialGeneration++ }, "generation_mismatch"},
		} {
			changed := want
			c.mutate(&changed)
			_, err := h.consumeEffect(c.step, carrier, changed, effectCommit)
			h.refusedLocal(c.step, err, presence.ClassStale, c.reason)
			h.conserve(c.step, before)
		}
		// Another actor's binding learns nothing about the challenge: the
		// refusal equals the one for an unknown handle, in every state.
		bobWant := h.wantBinding("bob", op, gate)
		_, err = h.consumeEffect("mismatch-actor", carrier, bobWant, effectCommit)
		h.refusedLocal("mismatch-actor", err, presence.ClassMissing, "challenge_unknown")
		h.conserve("mismatch-actor", before)
		_, err = h.consumeEffect("mismatch-actor-pending", carrierFor(pending.ChallengeID), bobWant, effectCommit)
		h.refusedLocal("mismatch-actor-pending", err, presence.ClassMissing, "challenge_unknown")
		h.conserve("mismatch-actor-pending", before)
		h.requireState("mismatch-readback", id, presence.StateConfirmed)

		// Commit once.
		consumed, err := h.consumeEffect("commit-once", carrier, want, effectCommit)
		if err != nil {
			t.Fatal(err)
		}
		if consumed.ChallengeID != id || consumed.BindingDigest != begun.BindingDigest || !consumed.Assurance.UserVerified || consumed.DryRun {
			t.Fatalf("consumption = %+v", consumed)
		}
		c := h.requireState("commit-once-readback", id, presence.StateConsumed)
		if c.Consumption == nil || c.Consumption.BindingDigest != begun.BindingDigest || c.Consumption.Method != op.Method {
			t.Fatalf("consumed mark = %+v", c.Consumption)
		}

		// A second consumption refuses, and the verifier callback refuses to
		// re-confirm a consumed challenge.
		before = h.digest()
		_, err = h.consumeEffect("second-consume", carrier, want, effectCommit)
		h.refusedLocal("second-consume", err, presence.ClassReplayed, "challenge_consumed")
		h.conserve("second-consume", before)
		r = h.complete("complete-after-consume", "alice", id, h.assert("alice", begun.PublicKey))
		h.refusedPresence("complete-after-consume", r, presence.ClassReplayed, "challenge_consumed")
		h.conserve("complete-after-consume", before)
		_, err = h.consumeEffect("mismatch-actor-consumed", carrier, bobWant, effectCommit)
		h.refusedLocal("mismatch-actor-consumed", err, presence.ClassMissing, "challenge_unknown")
		h.conserve("mismatch-actor-consumed", before)

		// Two concurrent writers race to consume one confirmed challenge:
		// exactly one commits; the other observes the consumed mark.
		raceOp := attestOperation("p5-race")
		race := h.confirmed("confirm-race", "alice", raceOp, gate)
		raceWant := h.wantBinding("alice", raceOp, gate)
		results := make(chan error, 2)
		for i := 0; i < 2; i++ {
			go func() { results <- h.consumeConcurrent(race.ChallengeID, raceWant) }()
		}
		var wins, refusals int
		for i := 0; i < 2; i++ {
			err := <-results
			switch class, reason, ok := presence.RefusalOf(err); {
			case err == nil:
				wins++
			case ok && class == presence.ClassReplayed && reason == "challenge_consumed":
				refusals++
			case errors.Is(err, driver.ErrCheckpointConflict):
				refusals++
			default:
				t.Fatalf("concurrent consume: unexpected %v", err)
			}
		}
		if wins != 1 || refusals != 1 {
			t.Fatalf("concurrent consume: %d commits, %d refusals", wins, refusals)
		}
		h.ev.readback("concurrent-consume", "race outcome", map[string]any{"commits": wins, "refusals": refusals})
		h.requireState("concurrent-consume-readback", race.ChallengeID, presence.StateConsumed)

		// A principal fact that changes after planning fails the commit
		// through the planned guards; the challenge stays confirmed and a
		// replanned consumption succeeds.
		guardOp := attestOperation("p5-guard")
		guarded := h.confirmed("confirm-guarded", "alice", guardOp, gate)
		guardWant := h.wantBinding("alice", guardOp, gate)
		var afterChange digest
		_, err = h.consumeEffectBetween("planned-fact-changed", carrierFor(guarded.ChallengeID), guardWant, effectCommit, func() {
			if _, err := h.registry.SetNodeStatus(h.ctx, nodeRef("hum-alice"), principal.StatusActive); err != nil {
				t.Fatal(err)
			}
			afterChange = h.digest()
		})
		if !errors.Is(err, driver.ErrCheckpointConflict) {
			t.Fatalf("commit after a planned fact changed: %v", err)
		}
		h.requireState("planned-fact-changed-readback", guarded.ChallengeID, presence.StateConfirmed)
		h.conserve("planned-fact-changed", afterChange)
		// The node generation is not part of the challenge binding, so the
		// replanned consumption commits.
		if _, err := h.consumeEffect("replanned-consume", carrierFor(guarded.ChallengeID), guardWant, effectCommit); err != nil {
			t.Fatalf("replanned consumption: %v", err)
		}
		h.requireState("replanned-consume-readback", guarded.ChallengeID, presence.StateConsumed)

		// A changed binding generation (rebind then retire) makes a confirmed
		// challenge stale.
		staleOp := attestOperation("p5-stale")
		stale := h.confirmed("confirm-stale", "alice", staleOp, gate)
		staleWant := h.wantBinding("alice", staleOp, gate)
		alice := h.ids["alice"]
		if _, err := h.registry.Bind(h.ctx, peopleIssuer, alice.subject, principal.KindUser, nodeRef("hum-extra")); err != nil {
			t.Fatal(err)
		}
		if _, err := h.registry.RetireTarget(h.ctx, peopleIssuer, alice.subject, principal.KindUser, nodeRef("hum-extra")); err != nil {
			t.Fatal(err)
		}
		before = h.digest()
		_, err = h.consumeEffect("stale-binding-generation", carrierFor(stale.ChallengeID), staleWant, effectCommit)
		h.refusedLocal("stale-binding-generation", err, presence.ClassStale, "generation_mismatch")
		h.conserve("stale-binding-generation", before)

		// Expiry refuses (half-open: at the expiry instant).
		expOp := attestOperation("p5-expiry")
		expiring := h.confirmed("confirm-expiring", "alice", expOp, gate)
		expWant := h.wantBinding("alice", expOp, gate)
		pendingExpiry, r := h.begin("begin-expiring-pending", "alice", attestOperation("p5-expiry-pending"), gate)
		h.ok("begin-expiring-pending", r)
		keep := h.confirmed("confirm-across-reopen", "alice", attestOperation("p5-reopen"), gate)
		keepWant := h.wantBinding("alice", attestOperation("p5-reopen"), gate)
		latest := expiring.ExpiresAt
		if pendingExpiry.ExpiresAt.After(latest) {
			latest = pendingExpiry.ExpiresAt
		}
		h.clock.advance(latest.Sub(h.clock.now()))
		before = h.digest()
		_, err = h.consumeEffect("expired", carrierFor(expiring.ChallengeID), expWant, effectCommit)
		h.refusedLocal("expired", err, presence.ClassStale, "challenge_expired")
		h.conserve("expired", before)
		r = h.complete("complete-after-expiry", "alice", pendingExpiry.ChallengeID, h.assert("alice", pendingExpiry.PublicKey))
		h.refusedPresence("complete-after-expiry", r, presence.ClassStale, "challenge_expired")
		h.conserve("complete-after-expiry", before)
		h.clock.advance(-presence.MaxLifetime)

		// Cold reopen: the consumed state and a confirmed challenge persist.
		h.reopen("cold-reopen")
		h.requireState("reopen-consumed-readback", id, presence.StateConsumed)
		before = h.digest()
		_, err = h.consumeEffect("consume-after-reopen", carrier, want, effectCommit)
		h.refusedLocal("consume-after-reopen", err, presence.ClassReplayed, "challenge_consumed")
		h.conserve("consume-after-reopen", before)
		h.requireState("reopen-confirmed-readback", keep.ChallengeID, presence.StateConfirmed)
		if _, err := h.consumeEffect("consume-confirmed-after-reopen", carrierFor(keep.ChallengeID), keepWant, effectCommit); err != nil {
			t.Fatal(err)
		}
		h.requireState("reopen-consumed-after", keep.ChallengeID, presence.StateConsumed)
	})
}

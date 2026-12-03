package v1attestcompose

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Presence serves the attest Presence port from the presence leaf's
// single-use consumption seam (presence.Seam).
//
// Plan runs before the write transaction. It reads the store's identity
// (Meta), builds the exact presence binding of the attest request and lets
// the seam observe the challenge and the principal facts it names. Consume
// runs inside the transaction and reads nothing: the seam checks the
// planned challenge, stages its consumed mark as a compare-and-set at the
// planned generation and guards the planned facts, all of which publish
// with the writer's commit.
//
// One clock: the seam samples its own clock inside the transaction and the
// receipt's ConsumedAt is that sample, so the port's now is not used. The
// host must give the presence service the same clock as the writer.
type Presence struct {
	store driver.Store
	seam  presence.Seam
}

var _ gateattest.Presence = (*Presence)(nil)

// NewPresence serves the attest presence port from seam (for example
// stepup.Extension.Seam()) on store, the store the seam's service is bound
// to. store is read only for its identity, before a transaction.
func NewPresence(store driver.Store, seam presence.Seam) (*Presence, error) {
	if nilDependency(store) || nilDependency(seam) {
		return nil, errors.New("v1attestcompose: the presence adapter needs the host store and the presence seam")
	}
	return &Presence{store: store, seam: seam}, nil
}

// plannedPresence is one planned consumption. It remembers the adapter that
// made it, so Consume refuses a plan from anywhere else.
type plannedPresence struct {
	owner *Presence
	plan  presence.Plan
}

var _ gateattest.PresencePlan = (*plannedPresence)(nil)

// LockRequests returns the seam's locks: an update lock on the challenge and
// share locks on the credential, binding, issuer and person facts.
func (p *plannedPresence) LockRequests() []driver.LockRequest {
	return p.plan.LockRequests()
}

// Plan runs before the write transaction. It builds the presence binding of
// want (see bindingFor) and plans the consumption of challengeID for exactly
// that binding. Params whose bound members cannot be digested are refused
// as invalid_params before the seam is asked. The seam's typed
// human_presence_required refusals (an absent handle, a caller that is not
// a directly authenticated human, an incomplete binding) pass through
// unchanged.
func (p *Presence) Plan(ctx context.Context, challengeID string, want gateattest.PresenceRequest) (gateattest.PresencePlan, error) {
	if p == nil || nilDependency(p.store) || nilDependency(p.seam) {
		return nil, errors.New("v1attestcompose: the presence adapter is not constructed")
	}
	meta, err := p.store.Meta(ctx)
	if err != nil {
		return nil, err
	}
	binding, err := bindingFor(meta, want)
	if err != nil {
		return nil, err
	}
	plan, err := p.seam.Plan(ctx, challengeID, binding)
	if err != nil {
		return nil, err
	}
	return &plannedPresence{owner: p, plan: plan}, nil
}

// Consume runs inside tx after Lock and Head and reads nothing. It consumes
// the planned challenge through the seam and returns the credential-free
// receipt. The seam's typed refusals (unknown, unconfirmed, consumed or
// expired challenge, or a binding that differs from the planned request)
// pass through unchanged. A plan this adapter did not make is an error and
// stages nothing. now is unused: the seam decides at its own clock (see
// Presence).
func (p *Presence) Consume(ctx context.Context, tx driver.WriteTx, plan gateattest.PresencePlan, now time.Time) (gateattest.PresenceReceipt, error) {
	if p == nil || nilDependency(p.seam) {
		return gateattest.PresenceReceipt{}, errors.New("v1attestcompose: the presence adapter is not constructed")
	}
	held, ok := plan.(*plannedPresence)
	if !ok || held == nil || held.owner != p {
		return gateattest.PresenceReceipt{}, errors.New("v1attestcompose: the presence plan was not made by this adapter")
	}
	consumed, err := p.seam.Consume(ctx, tx, held.plan)
	if err != nil {
		return gateattest.PresenceReceipt{}, err
	}
	return receiptOf(consumed), nil
}

// bindingFor builds the presence binding of one attest request, field by
// field. It must equal the binding auth.stepUp.begin stored for the same
// operation:
//
//   - store and incarnation: the store's identity (what Begin binds);
//   - installation: the caller's installation;
//   - method, idempotency key: the attest request's;
//   - params and expect digests: the attest params without humanPresence
//     and _meta (presence.RequestDigests of boundParams);
//   - scope: none (the begin call must omit scope);
//   - gate: the gate ref, epoch, statement, policy digest and workload
//     digest of the attest request (the sealed instance's policy digest and
//     workload commitment);
//   - actor, person, issuer, subject, credential, session and the
//     credential, binding, issuer and session generations: the resolved
//     caller's.
//
// The seam normalizes the refs. The writer's checks do not cover every
// number the digest refuses. A _meta member such as deadlineMs may hold an
// integer that a double cannot hold exactly; the binding never covers
// _meta, so boundParams removes it first and such a request still plans. A
// bound member may spell a number the digest cannot read, for example a
// branch-zero ref written as 0e99999999999999999999; that request is
// refused as invalid_params, the refusal presence.Service.Begin gives for
// the same params.
func bindingFor(meta driver.Meta, want gateattest.PresenceRequest) (presence.Binding, error) {
	bound, err := boundParams(want.Params)
	if err != nil {
		return presence.Binding{}, err
	}
	paramsDigest, expectDigest, err := presence.RequestDigests(bound)
	if err != nil {
		return presence.Binding{}, gateattest.RefuseInvalidParams(unboundParamsHint)
	}
	caller := want.Caller
	return presence.Binding{
		Store:          string(meta.StoreID),
		Incarnation:    meta.Incarnation,
		Installation:   caller.Installation,
		Method:         want.Method,
		ParamsDigest:   paramsDigest,
		ExpectDigest:   expectDigest,
		IdempotencyKey: want.IdempotencyKey,
		Scope:          "",
		Gate: &presence.GateBinding{
			Ref:            want.Gate.Ref,
			Epoch:          want.Gate.Epoch,
			Statement:      want.Gate.Statement,
			PolicyDigest:   want.Gate.PolicyDigest,
			WorkloadDigest: want.Gate.WorkloadDigest,
		},
		Actor:                clonePrincipalRef(caller.Actor),
		Person:               caller.Principal,
		Issuer:               caller.Issuer,
		Subject:              caller.Subject,
		CredentialID:         caller.CredentialID,
		CredentialGeneration: caller.CredentialGeneration,
		Session:              caller.Session,
		SessionGeneration:    caller.SessionGeneration,
		BindingGeneration:    caller.BindingGeneration,
		IssuerGeneration:     caller.IssuerGeneration,
	}, nil
}

// unboundParamsHint is the safe hint of an attest request whose bound
// params cannot be digested for a presence binding.
const unboundParamsHint = "params must be a JSON object whose numbers have exact double values"

// boundParams returns params without humanPresence and _meta, the members
// a presence binding never covers, so their values cannot fail the digest.
// presence.RequestDigests removes the same two members, and its digests
// come from RFC 8785 canonical JSON, so the digests of the result equal the
// digests of params whenever params can be digested. A value that is not a
// JSON object is refused as invalid_params.
func boundParams(params json.RawMessage) (json.RawMessage, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(params, &members); err != nil || members == nil {
		return nil, gateattest.RefuseInvalidParams(unboundParamsHint)
	}
	delete(members, "humanPresence")
	delete(members, "_meta")
	bound, err := json.Marshal(members)
	if err != nil {
		return nil, gateattest.RefuseInvalidParams(unboundParamsHint)
	}
	return bound, nil
}

// receiptOf maps one consumption to the attest presence receipt, field by
// field. The challenge is named by its protected key, a digest that never
// reveals the challenge handle.
func receiptOf(consumed presence.Consumption) gateattest.PresenceReceipt {
	return gateattest.PresenceReceipt{
		ChallengeKey:  presence.ChallengeKey(consumed.ChallengeID),
		BindingDigest: consumed.BindingDigest,
		Verifier:      consumed.Assurance.Verifier,
		ConfirmedAt:   consumed.Assurance.ConfirmedAt,
		ConsumedAt:    consumed.ConsumedAt,
		UserPresent:   consumed.Assurance.UserPresent,
		UserVerified:  consumed.Assurance.UserVerified,
	}
}

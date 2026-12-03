package v1attest_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Labelled test adapters for the gate.attest writer ports. They stand in for
// the presence, principal, authority and fence leaves the owner composes in
// the integrated matrix; none of them permits anything by default:
//   - an unregistered principal resolves inactive;
//   - only an explicit (actor, gate type, project, statement, issuer) tuple
//     permits attest, and visibility is the real fixed chain's bead.get read
//     decision;
//   - an unknown challenge handle is missing, and a fixture-confirmed one is
//     consumed once, only for the exact request it is bound to.
//
// Every adapter keeps the V1 plan-then-guard rule of the writer: its planning
// call reads the checkpoint plane before the write transaction and records
// the generation of each fact it relied on, and its in-transaction call
// reads nothing, guarding those generations (ExpectCheckpoint) or
// compare-and-setting them (StageCheckpoint) so a fact that changed in
// between fails the commit. Fixture records live under the reserved
// v1attest-fixture/ checkpoint namespace; sealed instances and subject
// indexes use the ordinary track's gate/instance and gate/subject layout.

// fixtureNamespace prefixes every adapter-owned checkpoint key.
const fixtureNamespace = "v1attest-fixture/"

// Payload kinds of the adapter-owned fixture records.
const (
	principalRecordKind = "v1attest.principal"
	challengeRecordKind = "v1attest.presence.challenge"
)

// challengeVerifier names the fixture verifier on every presence receipt:
// the challenge was confirmed by fixture seeding, not by a WebAuthn
// assertion (the production verifier is the presence leaf's cell).
const challengeVerifier = "v1attest-fixture-confirmed"

// Challenge states.
const (
	challengeConfirmed = "confirmed"
	challengeConsumed  = "consumed"
)

// maxChallengeLifetime bounds a fixture challenge like the presence leaf's
// challenge lifetime.
const maxChallengeLifetime = 5 * time.Minute

// fixtureEnvelope is the {"kind","body"} payload of an adapter-owned record.
type fixtureEnvelope struct {
	Kind string          `json:"kind"`
	Body json.RawMessage `json:"body"`
}

func encodeFixture(kind string, body any) ([]byte, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	return json.Marshal(fixtureEnvelope{Kind: kind, Body: raw})
}

// decodeFixture strictly decodes an adapter-owned record of kind into out:
// closed objects at every level and one document to EOF.
func decodeFixture(payload []byte, kind string, out any) error {
	var envelope fixtureEnvelope
	if err := strictDecode(payload, &envelope); err != nil {
		return fmt.Errorf("fixture record: %v", err)
	}
	if envelope.Kind != kind {
		return fmt.Errorf("fixture record kind %q is not %q", envelope.Kind, kind)
	}
	if err := strictDecode(envelope.Body, out); err != nil {
		return fmt.Errorf("fixture record %s: %v", kind, err)
	}
	return nil
}

func strictDecode(data []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return errors.New("trailing data after the record")
	}
	return nil
}

// actorKeyOf is the actor key of a fixture principal the test itself
// constructs; it panics on a malformed one. Adapter code paths the writer
// calls use adapterKey instead and return an error.
func actorKeyOf(p model.PrincipalRef) string {
	key, err := adapterKey(p)
	if err != nil {
		panic(err)
	}
	return key
}

// adapterKey is the actor key of a principal the writer hands an adapter.
func adapterKey(p model.PrincipalRef) (string, error) {
	key, ok := gateattest.ActorKey(p)
	if !ok {
		return "", fmt.Errorf("test adapter: principal %s/%s has no actor key", p.Kind, p.ID)
	}
	return key, nil
}

// inactiveReason keeps a registry record's inactivity reason non-empty.
func inactiveReason(reason string) string {
	if reason == "" {
		return "inactive"
	}
	return reason
}

func bareRef(p model.PrincipalRef) model.PrincipalRef {
	return model.PrincipalRef{Kind: p.Kind, ID: p.ID}
}

// fixtureFactLock is the read-fact lock of any checkpoint key, including the
// adapter-owned keys outside the gate namespace.
func fixtureFactLock(key string, mode driver.LockMode) (driver.LockRequest, error) {
	fact, err := driver.NewReadFact(key)
	if err != nil {
		return driver.LockRequest{}, err
	}
	return driver.LockRequest{Key: driver.LockKey{Kind: driver.LockReadFact, Fact: fact}, Mode: mode}, nil
}

// guardFacts stages a commit-time guard on every observed fact generation.
func guardFacts(ctx context.Context, tx driver.WriteTx, observed map[string]uint64) error {
	guard, ok := tx.(driver.CheckpointGuardTx)
	if !ok {
		return driver.ErrUnsupported
	}
	keys := make([]string, 0, len(observed))
	for key := range observed {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if err := guard.ExpectCheckpoint(ctx, key, observed[key]); err != nil {
			return err
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Principals: the checkpoint-plane fixture registry.

// principalKeyOf is the registry key of one principal.
func principalKeyOf(p model.PrincipalRef) string {
	return fixtureNamespace + "principal/" + frame(p.Kind, p.ID)
}

// principalRecord is one registry entry: the host-bound issuer, subject and
// credential facts of a principal, its principal node and type, its sponsor
// or explicit sponsor absence, its eligibility facts and whether it holds
// any authority. It never holds a bearer.
type principalRecord struct {
	Actor                model.PrincipalRef  `json:"actor"`
	Installation         string              `json:"installation"`
	Issuer               string              `json:"issuer"`
	Subject              string              `json:"subject"`
	Principal            model.Ref           `json:"principal"`
	PrincipalType        string              `json:"principalType"`
	Sponsor              *model.PrincipalRef `json:"sponsor,omitempty"`
	CredentialID         string              `json:"credentialId"`
	CredentialGeneration uint64              `json:"credentialGeneration"`
	BindingGeneration    uint64              `json:"bindingGeneration"`
	IssuerGeneration     uint64              `json:"issuerGeneration"`
	NodeGeneration       uint64              `json:"nodeGeneration"`
	SponsorGeneration    uint64              `json:"sponsorGeneration"`
	SessionGeneration    uint64              `json:"sessionGeneration"`
	ExpiresAt            time.Time           `json:"expiresAt"`
	Fields               map[string]string   `json:"fields"`
	MemberOf             []model.Ref         `json:"memberOf"`
	Active               bool                `json:"active"`
	Reason               string              `json:"reason,omitempty"`
}

func encodePrincipal(r principalRecord) ([]byte, error) {
	if r.Fields == nil {
		r.Fields = map[string]string{}
	}
	if r.MemberOf == nil {
		r.MemberOf = []model.Ref{}
	}
	r.ExpiresAt = r.ExpiresAt.UTC()
	return encodeFixture(principalRecordKind, r)
}

// fixturePrincipals resolves callers and earlier contributors from the
// registry. Resolve and Contributor read the caller's registry record
// before the write transaction and record its generation; Recheck and Live
// read nothing and guard that generation.
// LockRequests also opens the race window an AT4-replay-race sub-cell armed
// for the caller (raceHooks; a no-op otherwise).
type fixturePrincipals struct {
	store driver.CheckpointStore
	races *raceHooks
}

var _ gateattest.Principals = (*fixturePrincipals)(nil)

func (p *fixturePrincipals) load(ctx context.Context, actor model.PrincipalRef) (principalRecord, uint64, bool, error) {
	cp, err := p.store.LoadCheckpoint(ctx, principalKeyOf(actor))
	if err != nil || cp.Generation == 0 {
		return principalRecord{}, cp.Generation, false, err
	}
	var r principalRecord
	if err := decodeFixture(cp.Payload, principalRecordKind, &r); err != nil {
		return principalRecord{}, 0, false, err
	}
	want, err := adapterKey(actor)
	if err != nil {
		return principalRecord{}, 0, false, err
	}
	if got, err := adapterKey(r.Actor); err != nil || got != want {
		return principalRecord{}, 0, false, fmt.Errorf("principal registry record %s names another actor", principalKeyOf(actor))
	}
	return r, cp.Generation, true, nil
}

func (p *fixturePrincipals) Resolve(ctx context.Context, by model.PrincipalRef, now time.Time) (gateattest.Caller, error) {
	r, generation, found, err := p.load(ctx, by)
	if err != nil {
		return gateattest.Caller{}, err
	}
	observed := map[string]uint64{principalKeyOf(by): generation}
	inactive := func(reason string) (gateattest.Caller, error) {
		return gateattest.Caller{Actor: by, Reason: reason, Observed: observed}, nil
	}
	switch {
	case !found:
		return inactive("unregistered")
	case !sameSponsor(by.Sponsor, r.Sponsor):
		return inactive("sponsor_mismatch")
	case !r.Active:
		return inactive(inactiveReason(r.Reason))
	case !now.Before(r.ExpiresAt):
		return inactive("expired")
	}
	fields := make(map[string]gateattest.Scalar, len(r.Fields))
	for name, value := range r.Fields {
		fields[name] = gateattest.StringScalar(value)
	}
	c := gateattest.Caller{
		Installation: r.Installation, Issuer: r.Issuer, Subject: r.Subject, Kind: by.Kind, Principal: r.Principal,
		PrincipalType: r.PrincipalType, Actor: by, SponsorPresent: r.Sponsor != nil, CredentialID: r.CredentialID,
		CredentialGeneration: r.CredentialGeneration, BindingGeneration: r.BindingGeneration,
		IssuerGeneration: r.IssuerGeneration, NodeGeneration: r.NodeGeneration, SponsorGeneration: r.SponsorGeneration,
		SessionGeneration: r.SessionGeneration, ExpiresAt: r.ExpiresAt.UTC(), Fields: fields,
		MemberOf: append([]model.Ref(nil), r.MemberOf...), Active: true, Observed: observed,
	}
	if r.Sponsor != nil {
		sponsor := bareRef(*r.Sponsor)
		c.Sponsor = &sponsor
	}
	return c, nil
}

// sameSponsor reports whether the authenticated sponsor is exactly the
// registered one, absence included.
func sameSponsor(stamped, registered *model.PrincipalRef) bool {
	if stamped == nil || registered == nil {
		return stamped == nil && registered == nil
	}
	a, errA := adapterKey(*stamped)
	b, errB := adapterKey(*registered)
	return errA == nil && errB == nil && a == b
}

func (p *fixturePrincipals) LockRequests(c gateattest.Caller) ([]driver.LockRequest, error) {
	if key, err := adapterKey(c.Actor); err == nil {
		p.races.fire(raceLockPlan, key)
	}
	request, err := fixtureFactLock(principalKeyOf(c.Actor), driver.LockShare)
	return []driver.LockRequest{request}, err
}

func (p *fixturePrincipals) Recheck(ctx context.Context, tx driver.WriteTx, c gateattest.Caller, now time.Time) (gateattest.Caller, error) {
	if !c.Active {
		return c, nil
	}
	if !now.Before(c.ExpiresAt) {
		return gateattest.Caller{Actor: c.Actor, Reason: "expired", Observed: c.Observed}, nil
	}
	if err := guardFacts(ctx, tx, c.Observed); err != nil {
		return gateattest.Caller{}, err
	}
	return c, nil
}

// Contributor re-resolves an earlier contributor from its persisted
// identity. It is live while its registry record is active and unexpired
// and still binds the same installation, issuer, subject and credential
// (continuity-lite: full source-lifetime tracking is deferred in V1).
func (p *fixturePrincipals) Contributor(ctx context.Context, id gateattest.Identity, now time.Time) (gateattest.Contributor, error) {
	r, generation, found, err := p.load(ctx, id.Actor)
	if err != nil {
		return gateattest.Contributor{}, err
	}
	c := gateattest.Contributor{Identity: id, Observed: map[string]uint64{principalKeyOf(id.Actor): generation}}
	switch {
	case !found:
		c.Reason = "unregistered"
	case !r.Active:
		c.Reason = inactiveReason(r.Reason)
	case r.Installation != id.Installation || r.Issuer != id.Issuer || r.Subject != id.Subject || r.CredentialID != id.CredentialID:
		c.Reason = "identity_changed"
	default:
		c.Active = true
		c.ExpiresAt = r.ExpiresAt.UTC()
		if id.ExpiresAt.Before(c.ExpiresAt) {
			c.ExpiresAt = id.ExpiresAt.UTC()
		}
	}
	return c, nil
}

func (p *fixturePrincipals) IdentityLockRequests(id gateattest.Identity) ([]driver.LockRequest, error) {
	request, err := fixtureFactLock(principalKeyOf(id.Actor), driver.LockShare)
	return []driver.LockRequest{request}, err
}

func (p *fixturePrincipals) Live(ctx context.Context, tx driver.WriteTx, c gateattest.Contributor, now time.Time) (bool, error) {
	if err := guardFacts(ctx, tx, c.Observed); err != nil {
		return false, err
	}
	return c.Active && now.Before(c.ExpiresAt), nil
}

// ---------------------------------------------------------------------------
// Presence: fixture-confirmed challenges in the checkpoint plane.

// challengeKeyOf is the checkpoint key of one challenge handle: a digest
// that never reveals the handle.
func challengeKeyOf(id string) string {
	return fixtureNamespace + "presence/" + sha256Hex([]byte(id))
}

// challengeRecord is one fixture-confirmed challenge: the digest of the
// exact operation it authorizes, its state and its lifetime.
type challengeRecord struct {
	Actor         string     `json:"actor"`
	BindingDigest string     `json:"bindingDigest"`
	State         string     `json:"state"`
	IssuedAt      time.Time  `json:"issuedAt"`
	ConfirmedAt   time.Time  `json:"confirmedAt"`
	ExpiresAt     time.Time  `json:"expiresAt"`
	ConsumedAt    *time.Time `json:"consumedAt,omitempty"`
}

func encodeChallenge(r challengeRecord) ([]byte, error) {
	r.IssuedAt, r.ConfirmedAt, r.ExpiresAt = r.IssuedAt.UTC(), r.ConfirmedAt.UTC(), r.ExpiresAt.UTC()
	if r.ConsumedAt != nil {
		consumed := r.ConsumedAt.UTC()
		r.ConsumedAt = &consumed
	}
	return encodeFixture(challengeRecordKind, r)
}

// presenceBinding is the digest a challenge is bound to: the method, the
// digest of the params without humanPresence and _meta (the writer's own
// RFC 8785 request hash), the idempotency key, the gate statement with its
// sealed policy and workload digests, the actor and its credential.
func presenceBinding(want gateattest.PresenceRequest) (string, error) {
	paramsDigest, err := gateattest.RequestHash(want.Params)
	if err != nil {
		return "", err
	}
	actor, ok := gateattest.ActorKey(want.Caller.Actor)
	if !ok || want.Method == "" || want.IdempotencyKey == "" || want.Caller.CredentialID == "" {
		return "", errors.New("presence binding is incomplete")
	}
	type gateBinding struct {
		Ref            string `json:"ref"`
		Epoch          uint64 `json:"epoch"`
		Statement      string `json:"statement"`
		PolicyDigest   string `json:"policyDigest"`
		WorkloadDigest string `json:"workloadDigest"`
	}
	binding, err := json.Marshal(struct {
		Method         string      `json:"method"`
		ParamsDigest   string      `json:"paramsDigest"`
		IdempotencyKey string      `json:"idempotencyKey"`
		Gate           gateBinding `json:"gate"`
		Actor          string      `json:"actor"`
		CredentialID   string      `json:"credentialId"`
	}{want.Method, paramsDigest, want.IdempotencyKey,
		gateBinding{want.Gate.Ref.ID, want.Gate.Epoch, want.Gate.Statement, want.Gate.PolicyDigest, want.Gate.WorkloadDigest},
		actor, want.Caller.CredentialID})
	if err != nil {
		return "", err
	}
	return sha256Hex(binding), nil
}

// presenceRefusal is the presence leaf's typed refusal shape.
func presenceRefusal(class, reason string) error {
	return &model.Error{Message: "human presence check required", NotRetryable: true,
		Data: model.ErrorData{Code: gateattest.CodeHumanPresenceRequired, Details: map[string]any{"class": class, "reason": reason}}}
}

func validChallengeHandle(id string) bool {
	if id == "" || len(id) > gateattest.MaxChallengeIDBytes {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// fixturePresence consumes fixture-confirmed challenges. Plan observes the
// challenge before the write transaction (an unknown handle is missing);
// Consume decides from the plan inside the writer's transaction: a consumed
// challenge is replayed, an expired one or one bound to another request is
// stale, and otherwise the consumed state is staged by compare-and-set at
// the planned generation, publishing atomically with the writer's commit.
type fixturePresence struct{ store driver.CheckpointStore }

var _ gateattest.Presence = (*fixturePresence)(nil)

type fixturePresencePlan struct {
	key        string
	lock       driver.LockRequest
	generation uint64
	challenge  challengeRecord
	want       gateattest.PresenceRequest
}

// LockRequests is the update lock on the challenge's read fact.
func (p *fixturePresencePlan) LockRequests() []driver.LockRequest {
	return []driver.LockRequest{p.lock}
}

func (p *fixturePresence) Plan(ctx context.Context, id string, want gateattest.PresenceRequest) (gateattest.PresencePlan, error) {
	if !validChallengeHandle(id) {
		return nil, presenceRefusal("missing", "challenge_absent")
	}
	key := challengeKeyOf(id)
	lock, err := fixtureFactLock(key, driver.LockUpdate)
	if err != nil {
		return nil, err
	}
	cp, err := p.store.LoadCheckpoint(ctx, key)
	if err != nil {
		return nil, err
	}
	if cp.Generation == 0 {
		return nil, presenceRefusal("missing", "challenge_unknown")
	}
	var challenge challengeRecord
	if err := decodeFixture(cp.Payload, challengeRecordKind, &challenge); err != nil {
		return nil, err
	}
	return &fixturePresencePlan{key: key, lock: lock, generation: cp.Generation, challenge: challenge, want: want}, nil
}

func (p *fixturePresence) Consume(ctx context.Context, tx driver.WriteTx, plan gateattest.PresencePlan, now time.Time) (gateattest.PresenceReceipt, error) {
	pl, ok := plan.(*fixturePresencePlan)
	if !ok || pl == nil {
		return gateattest.PresenceReceipt{}, errors.New("presence test adapter: a foreign plan")
	}
	c := pl.challenge
	switch {
	case c.State == challengeConsumed:
		return gateattest.PresenceReceipt{}, presenceRefusal("replayed", "challenge_consumed")
	case c.State != challengeConfirmed:
		return gateattest.PresenceReceipt{}, presenceRefusal("required", "challenge_pending")
	case !now.Before(c.ExpiresAt):
		return gateattest.PresenceReceipt{}, presenceRefusal("stale", "challenge_expired")
	}
	digest, err := presenceBinding(pl.want)
	if err != nil {
		return gateattest.PresenceReceipt{}, err
	}
	actor, err := adapterKey(pl.want.Caller.Actor)
	if err != nil {
		return gateattest.PresenceReceipt{}, err
	}
	if digest != c.BindingDigest || actor != c.Actor {
		return gateattest.PresenceReceipt{}, presenceRefusal("stale", "binding_mismatch")
	}
	stager, ok := tx.(driver.CheckpointWriteTx)
	if !ok {
		return gateattest.PresenceReceipt{}, driver.ErrUnsupported
	}
	consumed := c
	consumedAt := now.UTC()
	consumed.State, consumed.ConsumedAt = challengeConsumed, &consumedAt
	payload, err := encodeChallenge(consumed)
	if err != nil {
		return gateattest.PresenceReceipt{}, err
	}
	if err := stager.StageCheckpoint(ctx, pl.key, pl.generation, payload); err != nil {
		return gateattest.PresenceReceipt{}, err
	}
	return gateattest.PresenceReceipt{ChallengeKey: pl.key, BindingDigest: c.BindingDigest, Verifier: challengeVerifier,
		ConfirmedAt: c.ConfirmedAt.UTC(), ConsumedAt: consumedAt, UserPresent: true, UserVerified: true}, nil
}

// ---------------------------------------------------------------------------
// Authority: real fixed-chain visibility, explicit revocable permit tuples.

// permitTuple is one explicit attest permit.
type permitTuple struct {
	Actor, GateType, Project, Statement, Issuer string
}

// permitTuples is the revocable in-memory permit list. It survives a cold
// reopen: it is fixture state, not store state.
type permitTuples struct {
	mu     sync.Mutex
	tuples map[permitTuple]bool
}

func newPermitTuples() *permitTuples { return &permitTuples{tuples: map[permitTuple]bool{}} }

func (p *permitTuples) grant(t permitTuple) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tuples[t] = true
}

func (p *permitTuples) revoke(t permitTuple) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	held := p.tuples[t]
	delete(p.tuples, t)
	return held
}

func (p *permitTuples) has(t permitTuple) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.tuples[t]
}

func (p *permitTuples) list() []permitTuple {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]permitTuple, 0, len(p.tuples))
	for t := range p.tuples {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		return strings.Join([]string{a.Actor, a.GateType, a.Project, a.Statement, a.Issuer}, "\x00") <
			strings.Join([]string{b.Actor, b.GateType, b.Project, b.Statement, b.Issuer}, "\x00")
	})
	return out
}

// fixtureAuthority decides visibility through the host's real fixed chain
// (Checker.BindAuthorization for Read on the gate bead as bead.get, on the
// writer's planning snapshot) and the attest permit from the explicit tuple
// list. Every answer is fenced on the host's ACL read fact, so a change of
// the fixed facts between planning and the locks restarts the call. The
// chain is empty: no marker stands in for a decision the chain did not make.
type fixtureAuthority struct {
	checker *authzrpc.Checker
	acl     driver.LockKey
	permits *permitTuples
}

var _ gateattest.Authority = (*fixtureAuthority)(nil)

func aclFence(ns authz.Namespace) (driver.LockKey, error) {
	fact, err := driver.NewReadFact(authz.ACLDependency(ns).Key)
	if err != nil {
		return driver.LockKey{}, err
	}
	return driver.LockKey{Kind: driver.LockReadFact, Fact: fact}, nil
}

func (a *fixtureAuthority) Decide(ctx context.Context, snapshot driver.Reader, by model.PrincipalRef, target gateattest.AttestTarget) (gateattest.AuthorityDecision, error) {
	bound, err := a.checker.BindAuthorization(ctx, snapshot, by, authz.Read, authz.Bead, "bead.get")
	if err != nil {
		return gateattest.AuthorityDecision{}, err
	}
	visible, err := bound.Check(ctx, []model.Ref{target.Gate})
	if err != nil {
		return gateattest.AuthorityDecision{}, err
	}
	if len(visible) != 1 {
		return gateattest.AuthorityDecision{}, errors.New("authority test adapter: the fixed chain returned no decision")
	}
	actor, err := adapterKey(by)
	if err != nil {
		return gateattest.AuthorityDecision{}, err
	}
	permit := a.permits.has(permitTuple{Actor: actor, GateType: target.GateType, Project: target.Project,
		Statement: target.Statement, Issuer: target.Issuer})
	return gateattest.AuthorityDecision{Permit: permit, Visible: visible[0], Fence: []driver.LockKey{a.acl}, Chain: []string{}}, nil
}

// ---------------------------------------------------------------------------
// Fence: an in-memory admission gate with a trace and stoppable actor keys.

// admissionFence admits one protected commit at a time. Acquire runs inside
// the driver's publication boundary, takes the exclusive admission slot and
// refuses a commit whose executing actor or any contributor it depends on
// is stopped; Committed, Aborted or Indeterminate releases the slot. stop
// takes the same slot, so it is ordered against in-flight admissions.
type admissionFence struct {
	slot chan struct{}

	mu      sync.Mutex
	stopped map[string]bool
	trace   []string
	intents []gateattest.FenceIntent
	tickets int
}

var _ gateattest.Fence = (*admissionFence)(nil)

func newAdmissionFence() *admissionFence {
	return &admissionFence{slot: make(chan struct{}, 1), stopped: map[string]bool{}}
}

func (f *admissionFence) record(id int, event string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.trace = append(f.trace, fmt.Sprintf("%d:%s", id, event))
}

// events returns ticket n's events in order.
func (f *admissionFence) events(n int) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	prefix := fmt.Sprintf("%d:", n)
	out := []string{}
	for _, e := range f.trace {
		if event, ok := strings.CutPrefix(e, prefix); ok {
			out = append(out, event)
		}
	}
	return out
}

func (f *admissionFence) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tickets
}

func (f *admissionFence) intent(n int) gateattest.FenceIntent {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.intents[n-1]
}

// stop marks an actor key stopped once no admission is in flight.
func (f *admissionFence) stop(ctx context.Context, actorKey string) error {
	select {
	case f.slot <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-f.slot }()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopped[actorKey] = true
	f.trace = append(f.trace, "stop:"+actorKey)
	return nil
}

func (f *admissionFence) Begin(_ context.Context, intent gateattest.FenceIntent) (gateattest.FenceTicket, error) {
	var keys []string
	for _, p := range append([]model.PrincipalRef{intent.Actor}, contributorActors(intent.Contributors)...) {
		key, err := adapterKey(p)
		if err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	f.mu.Lock()
	f.tickets++
	id := f.tickets
	f.intents = append(f.intents, intent)
	f.mu.Unlock()
	f.record(id, "begin")
	return &admissionTicket{fence: f, id: id, keys: keys}, nil
}

func contributorActors(ids []gateattest.Identity) []model.PrincipalRef {
	out := make([]model.PrincipalRef, len(ids))
	for i, id := range ids {
		out[i] = id.Actor
	}
	return out
}

type admissionTicket struct {
	fence *admissionFence
	id    int
	keys  []string

	mu   sync.Mutex
	held bool
}

func stoppedRefusal() error {
	return &model.Error{Message: "actor is stopped", NotRetryable: true,
		Data: model.ErrorData{Code: gateattest.CodeForbidden, Details: map[string]any{"reason": "stopped"}}}
}

func (t *admissionTicket) Acquire(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.held {
		return nil
	}
	select {
	case t.fence.slot <- struct{}{}:
	case <-ctx.Done():
		t.fence.record(t.id, "acquire-interrupted")
		return ctx.Err()
	}
	t.fence.record(t.id, "acquire")
	t.fence.mu.Lock()
	stopped := false
	for _, key := range t.keys {
		stopped = stopped || t.fence.stopped[key]
	}
	t.fence.mu.Unlock()
	if stopped {
		<-t.fence.slot
		return stoppedRefusal()
	}
	t.held = true
	return nil
}

func (t *admissionTicket) finish(event string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.fence.record(t.id, event)
	if t.held {
		t.held = false
		<-t.fence.slot
	}
}

func (t *admissionTicket) Committed()             { t.finish("committed") }
func (t *admissionTicket) Aborted()               { t.finish("aborted") }
func (t *admissionTicket) Indeterminate(_ string) { t.finish("indeterminate") }

// ---------------------------------------------------------------------------
// Instances: sealed gate instances and subject indexes in the checkpoint
// plane, in the ordinary track's layout, with the frozen gatestate codec.

func instanceKeyOf(gate model.Ref) string {
	return gateattest.KeyPrefix + "instance/" + gateattest.Frame(gate.ID, "0")
}

func subjectKeyOf(subject model.Ref) string {
	return gateattest.KeyPrefix + "subject/" + gateattest.Frame(subject.ID, "0")
}

// instancePayload is the ordinary track's {"kind":"gate.instance",
// "instance":...} payload with the frozen gatestate canonical bytes.
func instancePayload(instance gatestate.Instance) ([]byte, error) {
	body, err := gatestate.CanonicalBytes(instance)
	if err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		Kind     string          `json:"kind"`
		Instance json.RawMessage `json:"instance"`
	}{"gate.instance", body})
}

// subjectBinding and subjectIndex mirror the ordinary track's subject index:
// every sealed gate of one guarded subject, sorted by action.
type subjectBinding struct {
	Action string    `json:"action"`
	Gate   model.Ref `json:"gate"`
	Epoch  uint64    `json:"epoch"`
}

type subjectIndex struct {
	Subject  model.Ref        `json:"subject"`
	Bindings []subjectBinding `json:"bindings"`
}

func subjectIndexPayload(index subjectIndex) ([]byte, error) {
	return json.Marshal(struct {
		Kind  string       `json:"kind"`
		Index subjectIndex `json:"index"`
	}{"gate.subject", index})
}

// fixtureInstances reads sealed instances and subject indexes only in its
// planning calls; its rechecks guard the planned generations.
type fixtureInstances struct{ store driver.CheckpointStore }

var _ gateattest.Instances = (*fixtureInstances)(nil)

func (s *fixtureInstances) LockRequests(gate model.Ref) ([]driver.LockRequest, error) {
	request, err := gateattest.FactLock(instanceKeyOf(gate), driver.LockShare)
	return []driver.LockRequest{request}, err
}

func (s *fixtureInstances) Instance(ctx context.Context, gate model.Ref) (gatestate.Instance, uint64, bool, error) {
	cp, err := s.store.LoadCheckpoint(ctx, instanceKeyOf(gate))
	if err != nil || cp.Generation == 0 {
		return gatestate.Instance{}, 0, false, err
	}
	var envelope struct {
		Kind     string          `json:"kind"`
		Instance json.RawMessage `json:"instance"`
	}
	if err := strictDecode(cp.Payload, &envelope); err != nil || envelope.Kind != "gate.instance" {
		return gatestate.Instance{}, 0, false, fmt.Errorf("instances test adapter: invalid sealed instance payload at %s", instanceKeyOf(gate))
	}
	instance, err := gatestate.Decode(envelope.Instance)
	if err != nil {
		return gatestate.Instance{}, 0, false, err
	}
	return instance, cp.Generation, true, nil
}

func (s *fixtureInstances) Recheck(ctx context.Context, tx driver.WriteTx, gate model.Ref, generation uint64) error {
	return guardFacts(ctx, tx, map[string]uint64{instanceKeyOf(gate): generation})
}

func (s *fixtureInstances) ForSubject(ctx context.Context, subject model.Ref, action string) (gateattest.SubjectGate, bool, error) {
	cp, err := s.store.LoadCheckpoint(ctx, subjectKeyOf(subject))
	if err != nil || cp.Generation == 0 {
		return gateattest.SubjectGate{}, false, err
	}
	var envelope struct {
		Kind  string       `json:"kind"`
		Index subjectIndex `json:"index"`
	}
	if err := strictDecode(cp.Payload, &envelope); err != nil || envelope.Kind != "gate.subject" {
		return gateattest.SubjectGate{}, false, fmt.Errorf("instances test adapter: invalid subject index payload at %s", subjectKeyOf(subject))
	}
	for _, b := range envelope.Index.Bindings {
		if b.Action == action {
			return gateattest.SubjectGate{Gate: b.Gate, Epoch: b.Epoch, Generation: cp.Generation}, true, nil
		}
	}
	return gateattest.SubjectGate{}, false, nil
}

func (s *fixtureInstances) SubjectLockRequests(subject model.Ref) ([]driver.LockRequest, error) {
	request, err := gateattest.FactLock(subjectKeyOf(subject), driver.LockShare)
	return []driver.LockRequest{request}, err
}

func (s *fixtureInstances) RecheckSubject(ctx context.Context, tx driver.WriteTx, subject model.Ref, generation uint64) error {
	return guardFacts(ctx, tx, map[string]uint64{subjectKeyOf(subject): generation})
}

// ---------------------------------------------------------------------------
// Clock: real UTC time plus an explicit, monotone fixture offset.

// fixtureClock is the controllable clock port. It follows real time, so
// receipts, leases and changeset times stay ordered with the fixture
// seeding, and a cell moves it forward explicitly (for example past a
// challenge's expiry) with advance.
type fixtureClock struct {
	mu     sync.Mutex
	offset time.Duration
}

func (c *fixtureClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Now().UTC().Add(c.offset)
}

func (c *fixtureClock) advance(d time.Duration) {
	if d < 0 {
		panic("the fixture clock only moves forward")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.offset += d
}

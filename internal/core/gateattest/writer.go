package gateattest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// MaxAttempts bounds the optimistic attempts of one call. Planning state that
// changed before the locks were held (ErrStale), a driver conflict and a
// checkpoint generation conflict restart the call from a fresh snapshot;
// after the last attempt the call refuses with write_conflict.
const MaxAttempts = 4

// resolveTimeout bounds the receipt read that resolves an uncertain commit.
const resolveTimeout = 5 * time.Second

// AttestOutcome is the writer's answer: the exact result bytes the call's
// receipt holds, whether they replay an earlier execution, and the revision
// the result is consistent with.
type AttestOutcome struct {
	Result   json.RawMessage
	Replayed bool
	Revision model.Revision
}

// Writer is the protected gate.attest writer. It holds no mutable state;
// every call runs in its own transactions over the composed ports.
type Writer struct {
	store driver.Store
	lease driver.ActiveLease
	ports Ports
}

// NewWriter binds the writer to a store, its active lease and a complete
// port composition. A nil store, lease or port refuses construction: there
// is no default for any of them.
func NewWriter(store driver.Store, lease driver.ActiveLease, ports Ports) (*Writer, error) {
	if isNil(store) {
		return nil, fmt.Errorf("%w: the writer needs a store", ErrNoPort)
	}
	if isNil(lease) {
		return nil, fmt.Errorf("%w: the writer needs the store's active lease", ErrNoPort)
	}
	if err := ports.Validate(); err != nil {
		return nil, err
	}
	return &Writer{store: store, lease: lease, ports: ports}, nil
}

// Attest records one attributed observation of a gate epoch for the
// authenticated principal by and, when it settles the epoch, seals the
// decision and moves the gate node in the same commit.
//
// One attempt first plans, before any write transaction: on a pinned
// snapshot it reads the caller's receipt (a hit replays the original result
// bytes after reauthorizing the caller, a changed request refuses), the
// caller's protected resolution, the gate node, the sealed instance, the
// authority decision, the sealed policy and the epoch's records, runs the
// ordered refusals, plans the presence consumption and the liveness of
// earlier positive contributors, and plans the complete lock set. A
// planning refusal is returned only after a fresh read finds no receipt for
// the call; otherwise the attempt restarts into the replay path. The
// locked half then locks that set, takes the graph head, samples the clock
// once and rechecks without reading through the store (V1 forbids store
// reads inside a write transaction): first the call's receipt (a hit
// restarts into the replay path), then the transaction's own reads, the
// acquired lock states and commit-time guards on every planned generation.
// It refuses in a fixed order with nothing published, consumes the presence
// proof, stages the immutable observation, its exclusive-group claim and
// the tally at their planned generations, evaluates the policy over live
// positive contributions and, on a terminal outcome, stages the gate node
// transition and the decision. The commit runs behind the publication
// fence's admission ticket: CommitNoop for a pending observation (head
// unchanged), Commit at head+1 with one bead.updated event for a decision.
// A planned fact that changed before the commit fails it with
// driver.ErrCheckpointConflict, publishing nothing, and the attempt replans.
//
// Refusals are typed *model.Error values on closed codes and write nothing.
// A lost active lease refuses lease_not_held before planning and again
// before the write transaction. An uncertain commit resolves, after the
// transaction is closed, through a fresh receipt read and otherwise returns
// the driver's ErrIndeterminate. Any other driver error left over at the end
// is mapped to its closed catalog code (mapDriverError), so a fenced lease
// during Write, Lock or the commit is lease_not_held, never an untyped error.
func (w *Writer) Attest(ctx context.Context, by model.PrincipalRef, req Request) (AttestOutcome, error) {
	if w == nil || isNil(w.store) || isNil(w.lease) || w.ports.Validate() != nil {
		return AttestOutcome{}, fmt.Errorf("%w: the writer is not constructed", ErrNoPort)
	}
	c, err := checkCall(by, req)
	if err != nil {
		return AttestOutcome{}, err
	}
	for attempt := 0; attempt < MaxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return AttestOutcome{}, err
		}
		out, err := w.attempt(ctx, c)
		if err == nil || !restartable(err) {
			return out, mapDriverError(err)
		}
	}
	return AttestOutcome{}, refuseWriteConflict()
}

// mapDriverError maps a raw driver error left over at the end of a call the
// way the ordinary service maps its own (internal/core/service), so no
// driver sentinel crosses the JSON-RPC boundary as an untyped error: an
// uncertain publication passes through unchanged for the dispatcher to
// report, a typed refusal is kept, and an error with a closed catalog
// mapping (driver.ErrorMapping: a fenced lease, a changed incarnation)
// becomes a typed *model.Error with the mapping's details and its code's
// retryable flag, of which only lease_not_held is retryable. Anything else
// passes through; the dispatcher sanitizes it as internal_error.
func mapDriverError(err error) error {
	if err == nil {
		return nil
	}
	if _, uncertain := driver.Indeterminate(err); uncertain {
		return err
	}
	var refusal *model.Error
	if errors.As(err, &refusal) {
		return err
	}
	if code, details, ok := driver.ErrorMapping(err); ok {
		return &model.Error{Message: "gate attestation failed in storage",
			Data: model.ErrorData{Code: code, Details: details, Retryable: code == codeLeaseNotHeld}}
	}
	return err
}

// codeLeaseNotHeld is the closed wire code of a lost or taken-over active
// storage lease; the catalog flags it retryable.
const codeLeaseNotHeld model.ErrorCode = "lease_not_held"

// leaseHeld refuses lease_not_held once the store's active lease is lost
// (fenced, released or not renewed): such a server stops admitting reads
// and writes, and the caller retries against the new holder.
func (w *Writer) leaseHeld() error {
	select {
	case <-w.lease.Lost():
		return &model.Error{Message: "gate attestation lost the active storage lease",
			Data: model.ErrorData{Code: codeLeaseNotHeld, Hint: "active storage lease has been lost", Retryable: true}}
	default:
		return nil
	}
}

// call is one checked request.
type call struct {
	by           model.PrincipalRef
	principalKey string
	req          Request
	gate         model.Ref
	hash         string
	evidence     []Evidence
}

// checkCall runs the request shape checks: an authenticated principal, a
// branch-zero gate ID, a positive epoch, a statement key, unique evidence
// kinds with SHA-256 digests, a verified_operation presence carrier, no dry
// run, revision-only expectations on the gate itself, a receipt key without
// credential-shaped text and params whose strict decoding is exactly the
// typed request. It reads nothing, so its refusals depend on the request
// alone.
//
// Expectations name the gate only. gate.attest admits a write to the gate
// (its status, on a terminal decision) and to nothing else, and an
// expectation discloses its target's pre-image only as part of an admitted
// write (the base checker requires the write permit on every expectation
// target). An expectation on any other node, the gate's sealed subject
// included, is refused here, before any read, with the one hint every
// other node gets, so a refusal never tells the caller which node is the
// subject, whether it exists or at which revision.
//
// The idempotency key is copied into the observation and decision records,
// whose encoder refuses credential-shaped text (an API-key token prefix or
// a bearer marker) so that no credential is ever persisted. Such a key is
// therefore refused here as invalid params instead of failing every
// attempt at encoding with an untyped error.
func checkCall(by model.PrincipalRef, req Request) (*call, error) {
	actorKey, ok := ActorKey(by)
	if !ok || by.Validate() != nil || by.Kind == "anonymous" {
		return nil, RefuseUnauthenticated()
	}
	if principalKey, err := driver.PrincipalKey(by); err != nil || principalKey != actorKey {
		return nil, RefuseUnauthenticated()
	}
	if branchZeroNode(req.Gate) != nil {
		return nil, RefuseInvalidParams("ref must name a branch-zero node by ID")
	}
	if req.Epoch == 0 || req.Epoch > MaxExactInteger {
		return nil, RefuseInvalidParams("epoch must be a positive integer")
	}
	if !validKey(req.Statement) {
		return nil, RefuseInvalidParams("statement must be a statement key")
	}
	evidence := slices.Clone(req.Evidence)
	slices.SortFunc(evidence, func(a, b Evidence) int { return strings.Compare(a.Kind, b.Kind) })
	if validateEvidence(evidence) != nil {
		return nil, RefuseInvalidParams(fmt.Sprintf("evidence takes at most %d references with unique kinds and SHA-256 digests", MaxEvidence))
	}
	if p := req.Presence; p != nil && (p.Mode != PresenceModeVerifiedOperation || !validOpaque(p.ChallengeID, MaxChallengeIDBytes)) {
		return nil, RefuseInvalidParams("humanPresence must be {mode: verified_operation, challengeId}")
	}
	if req.DryRun {
		return nil, RefuseInvalidParams("gate.attest has no dry run")
	}
	if len(req.Expect) > MaxExpect {
		return nil, RefuseInvalidParams(fmt.Sprintf("expect takes at most %d preconditions", MaxExpect))
	}
	for _, e := range req.Expect {
		revision, err := uint64(0), error(nil)
		if e.Revision != nil {
			revision, err = e.Revision.Uint64()
		}
		if e.Revision == nil || err != nil || revision > MaxExactInteger || e.Field != "" || e.Hash != "" || branchZeroNode(e.Ref) != nil ||
			e.Ref.ID != req.Gate.ID {
			return nil, RefuseInvalidParams(expectHint)
		}
	}
	if !ValidIdempotencyKey(req.IdempotencyKey) {
		return nil, RefuseInvalidParams("an idempotency key of at least 128 bits is required")
	}
	if bearerShaped([]byte(req.IdempotencyKey)) {
		return nil, RefuseInvalidParams(credentialKeyHint)
	}
	parsed, err := ParseRequest(req.Params, req.IdempotencyKey)
	if err != nil {
		return nil, RefuseInvalidParams(err.Error())
	}
	if !sameRequest(parsed, req) {
		return nil, RefuseInvalidParams("params do not match the typed request")
	}
	hash, err := RequestHash(req.Params)
	if err != nil {
		return nil, RefuseInvalidParams(err.Error())
	}
	return &call{by: by, principalKey: actorKey, req: req, gate: normalizeRef(req.Gate), hash: hash, evidence: evidence}, nil
}

// The request-shape refusal hints of an expectation and of a receipt key.
// They describe the request only, never stored state.
const (
	expectHint        = "expect takes revision preconditions on the gate only"
	credentialKeyHint = "the idempotency key must not contain credential-shaped text"
)

// restartable reports the errors that restart an attempt from a fresh
// snapshot. A typed refusal or an uncertain commit never restarts.
func restartable(err error) bool {
	if _, uncertain := driver.Indeterminate(err); uncertain {
		return false
	}
	var refusal *model.Error
	if errors.As(err, &refusal) {
		return false
	}
	return errors.Is(err, ErrStale) || errors.Is(err, driver.ErrConflict) || errors.Is(err, driver.ErrCheckpointConflict)
}

// attempt runs one optimistic attempt. The active lease is checked before
// the receipt read and planning, and again before the write transaction
// opens.
func (w *Writer) attempt(ctx context.Context, c *call) (AttestOutcome, error) {
	if err := w.leaseHeld(); err != nil {
		return AttestOutcome{}, err
	}
	reader, err := w.reader(ctx)
	if err != nil {
		return AttestOutcome{}, err
	}
	defer reader.Close()
	prior, err := reader.IdempotencyByKey(ctx, c.principalKey, "", Method, c.req.IdempotencyKey)
	if err != nil {
		return AttestOutcome{}, err
	}
	if prior != nil {
		return w.replay(ctx, reader, c, prior)
	}
	p, err := w.plan(ctx, reader, c)
	if err != nil {
		return AttestOutcome{}, w.planningRefusal(ctx, c, err)
	}
	if err := reader.Close(); err != nil {
		return AttestOutcome{}, err
	}
	if err := w.leaseHeld(); err != nil {
		return AttestOutcome{}, err
	}
	return w.publish(ctx, c, p)
}

// planningRefusal returns a typed refusal of the planning phase only once a
// fresh snapshot shows the call still has no receipt; any other error
// passes through unchanged.
//
// The call's receipt is read on the pinned planning snapshot, but planning
// then reads the epoch's records (Storage.Peek) and the presence plan at
// their latest committed state. An execution of this very request (the
// same principal, method and key) that commits in between, for example a
// lost-reply retry overlapping its original, leaves planning looking at its
// own committed effects: its observation is a duplicate, its decision
// settled the epoch, its proof is consumed. The receipt and those records
// publish atomically, so a receipt found now restarts the call into the
// replay path, which answers exactly as a call that started after that
// commit: the original result bytes for the same request, and
// idempotency_key_reused for a changed one.
func (w *Writer) planningRefusal(ctx context.Context, c *call, err error) error {
	var refusal *model.Error
	if !errors.As(err, &refusal) {
		return err
	}
	live, rerr := w.receiptLive(ctx, c)
	if rerr != nil {
		return rerr
	}
	if live {
		return fmt.Errorf("%w: the call's receipt was committed while it was planning", ErrStale)
	}
	return err
}

// reader opens a snapshot of the store's current incarnation at its head.
func (w *Writer) reader(ctx context.Context) (driver.Reader, error) {
	meta, err := w.store.Meta(ctx)
	if err != nil {
		return nil, err
	}
	reader, err := w.store.Read(ctx, driver.View{Incarnation: meta.Incarnation})
	if err != nil {
		return nil, err
	}
	if reader.Snapshot().At == nil {
		_ = reader.Close()
		return nil, errors.New("gateattest: the driver returned an unbound snapshot")
	}
	return reader, nil
}

// replay answers a call whose receipt already exists. A changed request
// refuses. The same request returns the original result bytes after the
// caller is reauthorized on the pinned snapshot exactly as a fresh call
// would be: an inactive caller is refused, a gate hidden from a caller
// without a permit is not found, and a visible gate without a permit is
// forbidden. Nothing is locked, consumed or written.
func (w *Writer) replay(ctx context.Context, snapshot driver.Reader, c *call, prior *driver.IdempotencyRecord) (AttestOutcome, error) {
	if prior.RequestHash != c.hash {
		return AttestOutcome{}, RefuseIdempotencyKeyReused()
	}
	if prior.ResponsePending {
		return AttestOutcome{}, refuseBusy("the original attestation has not finalized its response")
	}
	result, revision, err := receiptResult(prior.Commit, c.gate)
	if err != nil {
		return AttestOutcome{}, err
	}
	caller, err := w.resolve(ctx, c, w.ports.Clock().UTC())
	if err != nil {
		return AttestOutcome{}, err
	}
	if _, err := w.authorize(ctx, snapshot, c, caller); err != nil {
		return AttestOutcome{}, err
	}
	return AttestOutcome{Result: result, Replayed: true, Revision: revision}, nil
}

// receiptResult returns the one gate.attest result a receipt holds.
func receiptResult(commit model.Commit, gate model.Ref) (json.RawMessage, model.Revision, error) {
	if len(commit.Results) != 1 || len(commit.Results[0].Record) == 0 || !sameRef(normalizeRef(commit.Results[0].Ref), gate) {
		return nil, "", errors.New("gateattest: the receipt does not hold one gate.attest result for this gate")
	}
	r := commit.Results[0]
	return append(json.RawMessage(nil), r.Record...), r.Revision, nil
}

// resolve maps the authenticated principal through the principals port and
// requires the exact principal the transport stamped and an active caller.
func (w *Writer) resolve(ctx context.Context, c *call, now time.Time) (Caller, error) {
	caller, err := w.ports.Principals.Resolve(ctx, c.by, now)
	if err != nil {
		return Caller{}, err
	}
	return checkCaller(c, caller)
}

func checkCaller(c *call, caller Caller) (Caller, error) {
	if !reflect.DeepEqual(caller.Actor, c.by) {
		return Caller{}, RefuseUnauthenticated()
	}
	if err := caller.Validate(); err != nil {
		return Caller{}, fmt.Errorf("gateattest: the principals port resolved an invalid caller: %w", err)
	}
	if !caller.Active {
		return Caller{}, RefuseIneligible(ClassInactive)
	}
	return caller, nil
}

// authorized is the authorization state of a call at one snapshot.
type authorized struct {
	node       NodeState
	instance   gatestate.Instance
	generation uint64
	decision   AuthorityDecision
}

// authorize reads the gate node and its sealed instance and asks the
// authority. An absent node, a record that is not a bead and a node without
// a sealed instance are not found; a gate the caller can neither see nor
// attest is not found the same way; a visible gate without the attest
// permit is forbidden.
func (w *Writer) authorize(ctx context.Context, snapshot driver.Reader, c *call, caller Caller) (authorized, error) {
	node, found, err := w.ports.GateNode.Read(ctx, snapshot, c.gate)
	if err != nil {
		return authorized{}, err
	}
	if !found || node.Kind != nodeKind {
		return authorized{}, RefuseNotFound()
	}
	instance, generation, found, err := w.ports.Instances.Instance(ctx, c.gate)
	if err != nil {
		return authorized{}, err
	}
	if !found {
		return authorized{}, RefuseNotFound()
	}
	if instance.Validate() != nil || generation == 0 || !sameRef(normalizeRef(instance.Gate), c.gate) {
		return authorized{}, errors.New("gateattest: the instances port returned an inconsistent sealed instance")
	}
	target := AttestTarget{
		Gate: c.gate, Subject: normalizeRef(instance.Subject), GateType: node.Type, Project: node.Project,
		Policy: instance.Policy, Statement: c.req.Statement, Issuer: caller.Issuer,
	}
	decision, err := w.ports.Authority.Decide(ctx, snapshot, c.by, target)
	if err != nil {
		return authorized{}, err
	}
	if err := decision.Validate(); err != nil {
		return authorized{}, fmt.Errorf("gateattest: the authority port returned an invalid decision: %w", err)
	}
	if !decision.Permit {
		if !decision.Visible {
			return authorized{}, RefuseNotFound()
		}
		return authorized{}, RefusePermit()
	}
	return authorized{node: node, instance: instance, generation: generation, decision: decision}, nil
}

// callKeys are the gate checkpoint keys one call touches.
type callKeys struct {
	tally, observation, group, decision string
}

// plan is the planning state of one attempt. Everything the locked half
// relies on is read here, before the write transaction, together with the
// checkpoint generation it was read at; the locked half reads nothing
// through the store and guards or compare-and-sets those generations.
type plan struct {
	incarnation string
	caller      Caller
	authorized
	fence     []driver.LockState
	policy    Policy
	statement Statement
	// from lists the source statuses of the policy's outcome actions; the
	// gate is open while its status is in every one of them.
	from    [][]string
	success map[string]bool
	keys    callKeys
	// epoch is the epoch's records as planning read them; the locked half
	// guards or compare-and-sets exactly these generations.
	epoch    epochState
	positive []TallyEntry
	// contributors is the planned state of every earlier positive
	// contributor, by tally entry key.
	contributors map[string]Contributor
	presence     bool
	presencePlan PresencePlan
	want         PresenceRequest
	locks        []driver.LockRequest
}

// plan resolves and authorizes the caller on the pinned snapshot, binds the
// sealed policy, checks the gate expectations, reads the epoch's records,
// runs the ordered refusals against them, plans the presence consumption
// and the earlier contributors' liveness, and plans the complete lock set.
// It is the only phase that reads through the store. Its typed refusals are
// final only after planningRefusal found no receipt for the call.
func (w *Writer) plan(ctx context.Context, snapshot driver.Reader, c *call) (*plan, error) {
	now := w.ports.Clock().UTC()
	caller, err := w.resolve(ctx, c, now)
	if err != nil {
		return nil, err
	}
	auth, err := w.authorize(ctx, snapshot, c, caller)
	if err != nil {
		return nil, err
	}
	if auth.node.Unsupported != "" {
		return nil, refuseUnsupported("this gate node shape cannot be settled by the attestation writer")
	}
	p := &plan{incarnation: snapshot.Snapshot().Incarnation, caller: caller, authorized: auth}
	if len(auth.decision.Fence) != 0 {
		if p.fence, err = snapshot.Observe(ctx, auth.decision.Fence); err != nil {
			return nil, err
		}
		if len(p.fence) != len(auth.decision.Fence) {
			return nil, errors.New("gateattest: the snapshot did not observe every authority fence key")
		}
	}
	if err := w.bindPolicy(c, p); err != nil {
		return nil, err
	}
	if err := checkExpectations(c, auth.node.Revision); err != nil {
		return nil, err
	}
	if p.keys, err = keysOf(c, p.statement); err != nil {
		return nil, err
	}
	if p.epoch, err = w.readEpoch(ctx, p); err != nil {
		return nil, err
	}
	if err := epochRefusal(c, p, auth.node, auth.instance, p.epoch); err != nil {
		return nil, err
	}
	admission, err := admitCaller(c, p, caller, auth.instance, p.epoch.tally)
	if err != nil {
		return nil, err
	}
	p.contributors = map[string]Contributor{}
	if p.epoch.tally != nil {
		for _, e := range p.epoch.tally.Entries {
			if !p.positiveEntry(e) {
				continue
			}
			contributor, err := w.ports.Principals.Contributor(ctx, e.Identity, now)
			if err != nil {
				return nil, err
			}
			if err := contributor.Validate(); err != nil || !reflect.DeepEqual(contributor.Identity.normalized(), e.Identity.normalized()) {
				return nil, errors.New("gateattest: the principals port resolved an invalid earlier contributor")
			}
			p.positive = append(p.positive, e)
			p.contributors[e.Key] = contributor
		}
	}
	p.presence = admission.RequiresPresence
	p.want = PresenceRequest{
		Method: Method, Params: append(json.RawMessage(nil), c.req.Params...), IdempotencyKey: c.req.IdempotencyKey,
		Gate: PresenceGate{Ref: c.gate, Epoch: c.req.Epoch, Statement: c.req.Statement,
			PolicyDigest: auth.instance.PolicyDigest, WorkloadDigest: auth.instance.WorkloadCommitment},
		Caller: caller,
	}
	if p.presence {
		if p.presencePlan, err = w.ports.Presence.Plan(ctx, c.req.Presence.ChallengeID, p.want); err != nil {
			return nil, err
		}
		if isNil(p.presencePlan) {
			return nil, errors.New("gateattest: the presence port planned no consumption")
		}
	}
	if p.locks, err = w.planLocks(c, p); err != nil {
		return nil, err
	}
	return p, nil
}

// bindPolicy resolves the gate's sealed policy, refuses one this writer
// cannot evaluate, checks the statement and its evidence kinds, and
// resolves the gate workflow's outcome transitions.
func (w *Writer) bindPolicy(c *call, p *plan) error {
	policy, ok := w.ports.Policies.Policy(p.instance.Policy, p.instance.PolicyDigest)
	if !ok {
		return RefusePrecondition(ReasonPolicyChanged)
	}
	if err := policy.Validate(); err != nil {
		return fmt.Errorf("gateattest: the policies port returned an invalid policy: %w", err)
	}
	if !evaluable(policy) {
		return RefusePrecondition(ReasonPolicyUnsupported)
	}
	statement, ok := policy.Statements[c.req.Statement]
	if !ok {
		return RefuseInvalidParams("the gate's policy declares no such statement")
	}
	for _, e := range c.evidence {
		if !slices.Contains(statement.EvidenceKinds, e.Kind) {
			return RefuseInvalidParams("an evidence kind is not declared by the statement")
		}
	}
	actions := []string{policy.OnSuccess}
	if policy.OnFailure != "" {
		actions = append(actions, policy.OnFailure)
	}
	for _, action := range actions {
		from, to, ok := w.ports.Policies.Transition(p.node.Type, action)
		if !ok || len(from) == 0 || !validKey(to) {
			return RefusePrecondition(ReasonPolicyUnsupported)
		}
		p.from = append(p.from, from)
	}
	p.policy, p.statement = policy, statement
	p.success = map[string]bool{}
	for _, pl := range policy.Leaves() {
		if !pl.Failure {
			p.success[pl.Leaf.ID] = true
		}
	}
	return nil
}

// evaluable reports whether the V1 writer can evaluate policy: timeouts and
// live-session leaves need lifetime tracking it does not have.
func evaluable(policy Policy) bool {
	if policy.Timeout != nil {
		return false
	}
	for _, pl := range policy.Leaves() {
		if pl.Leaf.RequireLiveSession {
			return false
		}
	}
	return true
}

// positiveEntry reports whether an observation counts toward a success-tree
// leaf, so its contribution must still be live when a decision counts it.
func (p *plan) positiveEntry(e TallyEntry) bool {
	for _, c := range e.Leaves {
		if p.success[c.Leaf] {
			return true
		}
	}
	return false
}

func (p *plan) open(status string) bool {
	for _, from := range p.from {
		if !slices.Contains(from, status) {
			return false
		}
	}
	return true
}

// checkExpectations requires every revision expectation, each naming the
// gate (checkCall refused any other node), to hold against the gate
// record's revision. The gate record is present here, so an expectation of
// its absence (revision zero) fails.
func checkExpectations(c *call, gateRevision model.Revision) error {
	for _, e := range c.req.Expect {
		if e.Ref.ID != c.gate.ID {
			return RefuseInvalidParams(expectHint)
		}
		if want := *e.Revision; want.IsZero() || gateRevision.String() != want.String() {
			return RefusePrecondition(ReasonExpectation)
		}
	}
	return nil
}

func keysOf(c *call, statement Statement) (callKeys, error) {
	actorKey, _ := ActorKey(c.by)
	var keys callKeys
	var err error
	if keys.tally, err = TallyKey(c.gate, c.req.Epoch); err != nil {
		return callKeys{}, err
	}
	if keys.observation, err = ObservationKey(c.gate, c.req.Epoch, actorKey, c.req.Statement); err != nil {
		return callKeys{}, err
	}
	if keys.decision, err = DecisionKey(c.gate, c.req.Epoch); err != nil {
		return callKeys{}, err
	}
	if statement.ExclusiveGroup != "" {
		if keys.group, err = GroupKey(c.gate, c.req.Epoch, actorKey, statement.ExclusiveGroup); err != nil {
			return callKeys{}, err
		}
	}
	return keys, nil
}

// epochState is the epoch's records as one read saw them.
type epochState struct {
	decisionGen    uint64
	tallyGen       uint64
	tally          *Tally
	observationGen uint64
	observation    *Observation
	groupGen       uint64
	group          *Group
}

// readEpoch peeks and strictly decodes the epoch's records before the write
// transaction. A tally recorded under another sealed binding refuses as a
// changed policy.
//
// Each peek reads the latest committed state on its own, not one snapshot,
// so a concurrent commit (another call's, or this very request's original
// when a lost-reply retry overlaps it) can land between any two of them.
// The records are append-only, and one commit publishes an observation
// together with its tally entry, its exclusive-group claim and, on a
// terminal outcome, the decision. The keys are read in the order decision,
// tally, exclusive-group claim, observation, so every view such a commit
// can leave is either refused by epochRefusal with a typed refusal (which
// planningRefusal turns into the replay of the call's own original) or
// caught by the locked half's guards and compare-and-set writes:
//   - a commit after the group read shows the observation without its
//     claim: duplicate_observation, or nothing of this actor (both keys
//     absent), whose compare-and-set from generation zero then fails;
//   - a commit before the group read shows the claim and, read after it,
//     the observation: duplicate_observation for the same statement and
//     exclusive_group_conflict for the other statement of the group.
//
// A claim with the call's own statement whose observation is absent is
// therefore never a view of a concurrent commit, only an inconsistent
// store, and epochRefusal keeps it an internal error.
func (w *Writer) readEpoch(ctx context.Context, p *plan) (epochState, error) {
	load := w.ports.Storage.Peek
	var s epochState
	cp, err := load(ctx, p.keys.decision)
	if err != nil {
		return epochState{}, err
	}
	if s.decisionGen = cp.Generation; cp.Generation != 0 {
		if _, err := decodeAt(p.keys.decision, cp.Payload, DecodeDecision); err != nil {
			return epochState{}, err
		}
	}
	if cp, err = load(ctx, p.keys.tally); err != nil {
		return epochState{}, err
	}
	if s.tallyGen = cp.Generation; cp.Generation != 0 {
		t, err := decodeAt(p.keys.tally, cp.Payload, DecodeTally)
		if err != nil {
			return epochState{}, err
		}
		if t.Policy != p.instance.Policy || t.PolicyDigest != p.instance.PolicyDigest || t.WorkloadCommitment != p.instance.WorkloadCommitment {
			return epochState{}, RefusePrecondition(ReasonPolicyChanged)
		}
		s.tally = &t
	}
	// The exclusive-group claim is read before the observation (see above).
	if p.keys.group != "" {
		if cp, err = load(ctx, p.keys.group); err != nil {
			return epochState{}, err
		}
		if s.groupGen = cp.Generation; cp.Generation != 0 {
			g, err := decodeAt(p.keys.group, cp.Payload, DecodeGroup)
			if err != nil {
				return epochState{}, err
			}
			s.group = &g
		}
	}
	if cp, err = load(ctx, p.keys.observation); err != nil {
		return epochState{}, err
	}
	if s.observationGen = cp.Generation; cp.Generation != 0 {
		o, err := decodeAt(p.keys.observation, cp.Payload, DecodeObservation)
		if err != nil {
			return epochState{}, err
		}
		s.observation = &o
	}
	return s, nil
}

// decodeAt strictly decodes a stored record and requires it to live under
// exactly the key it derives.
func decodeAt[T interface{ Key() (string, error) }](key string, payload []byte, decode func([]byte) (T, error)) (T, error) {
	var zero T
	value, err := decode(payload)
	if err != nil {
		return zero, fmt.Errorf("gateattest: stored record %q: %w", key, err)
	}
	if derived, err := value.Key(); err != nil || derived != key {
		return zero, fmt.Errorf("gateattest: stored record %q belongs under another key", key)
	}
	return value, nil
}

// epochRefusal runs the first ordered refusals on one view of the epoch:
// the epoch, a settled epoch, a duplicate observation and an exclusive
// group conflict. It reads nothing. A refusal caused by this very
// request's concurrent commit (its own decision or observation) restarts
// into the replay path through planningRefusal in the planning phase and
// through the receipt check that opens recheck under the locks. Because
// readEpoch reads the group claim before the observation, a claim with
// this statement but no observation is no view of a concurrent commit: it
// is an inconsistent store and stays an internal error.
func epochRefusal(c *call, p *plan, node NodeState, instance gatestate.Instance, s epochState) error {
	if instance.Epoch != c.req.Epoch {
		return RefusePrecondition(ReasonEpochMismatch)
	}
	if s.decisionGen != 0 || s.tally != nil && s.tally.Settled || !p.open(node.Status) {
		return RefusePrecondition(ReasonEpochSettled)
	}
	if s.observation != nil {
		return RefusePrecondition(ReasonDuplicateObservation)
	}
	if g := s.group; g != nil {
		if g.Statement == c.req.Statement {
			return errors.New("gateattest: an exclusive group claim exists without its observation")
		}
		return RefusePrecondition(ReasonExclusiveGroupConflict)
	}
	return nil
}

// receiptLive reports, through a fresh snapshot opened before any write
// transaction, whether the call's receipt scope (principal, method, key)
// holds a receipt, for this request or a changed one; the replay path then
// tells the two apart.
func (w *Writer) receiptLive(ctx context.Context, c *call) (bool, error) {
	reader, err := w.reader(ctx)
	if err != nil {
		return false, err
	}
	defer reader.Close()
	prior, err := reader.IdempotencyByKey(ctx, c.principalKey, "", Method, c.req.IdempotencyKey)
	if err != nil {
		return false, err
	}
	return prior != nil, nil
}

// admitCaller runs the remaining ordered refusals: the sealed statement
// classes, the policy admission (ineligible or presence required), a
// superfluous presence carrier, and a full tally.
func admitCaller(c *call, p *plan, caller Caller, instance gatestate.Instance, tally *Tally) (Admission, error) {
	if len(instance.StatementClasses) != 0 &&
		!slices.Contains(instance.StatementClasses, gatestate.StatementClass{Statement: c.req.Statement, Issuer: caller.Issuer}) {
		return Admission{}, RefuseIneligible(ClassStatementClass)
	}
	admission, err := Admit(p.policy, c.req.Statement, caller.Facts(), instance.Duties, c.req.Presence != nil)
	if err != nil {
		return Admission{}, fmt.Errorf("gateattest: admission: %w", err)
	}
	if admission.Refusal != nil {
		return Admission{}, RefuseIneligible(admission.Refusal.Class)
	}
	if admission.NeedsPresence {
		return Admission{}, RefusePresenceRequired()
	}
	if c.req.Presence != nil && !admission.RequiresPresence {
		return Admission{}, RefuseInvalidParams("this statement takes no humanPresence proof")
	}
	if tally != nil && tally.Full() {
		return Admission{}, RefusePrecondition(ReasonTallyFull)
	}
	return admission, nil
}

// planLocks joins every lock the attempt needs into one sorted set: the
// gate node transition locks, the sealed instance, the epoch's tally,
// observation, group and decision keys for update, the presence challenge
// when a proof is consumed, the caller's facts, the facts of every earlier
// positive contributor and the authority fence keys. Expectations name the
// gate only, whose record the transition locks already hold.
func (w *Writer) planLocks(c *call, p *plan) ([]driver.LockRequest, error) {
	var sets [][]driver.LockRequest
	add := func(set []driver.LockRequest, err error) error {
		if err != nil {
			return err
		}
		sets = append(sets, set)
		return nil
	}
	if err := add(w.ports.GateNode.LockRequests(c.gate)); err != nil {
		return nil, err
	}
	if err := add(w.ports.Instances.LockRequests(c.gate)); err != nil {
		return nil, err
	}
	for _, key := range []string{p.keys.tally, p.keys.observation, p.keys.group, p.keys.decision} {
		if key == "" {
			continue
		}
		request, err := w.ports.Storage.LockRequest(key, driver.LockUpdate)
		if err := add([]driver.LockRequest{request}, err); err != nil {
			return nil, err
		}
	}
	if p.presence {
		sets = append(sets, p.presencePlan.LockRequests())
	}
	if err := add(w.ports.Principals.LockRequests(p.caller)); err != nil {
		return nil, err
	}
	for _, e := range p.positive {
		if err := add(w.ports.Principals.IdentityLockRequests(e.Identity)); err != nil {
			return nil, err
		}
	}
	fence := make([]driver.LockRequest, 0, len(p.decision.Fence))
	for _, key := range p.decision.Fence {
		fence = append(fence, driver.LockRequest{Key: key, Mode: driver.LockShare})
	}
	sets = append(sets, fence)
	return MergeLocks(sets...)
}

// uncertain is a commit whose outcome is unknown. The transaction is closed
// before the outcome is resolved through a fresh receipt read, so no store
// read ever runs while the write transaction is open.
type uncertain struct {
	ours    json.RawMessage
	unknown driver.ErrIndeterminate
}

// publish runs the locked half of an attempt in one write transaction and
// closes it before resolving an uncertain commit.
func (w *Writer) publish(ctx context.Context, c *call, p *plan) (AttestOutcome, error) {
	tx, err := w.store.Write(ctx, w.lease)
	if err != nil {
		return AttestOutcome{}, err
	}
	out, unknown, err := w.locked(ctx, tx, c, p)
	_ = tx.Rollback(context.WithoutCancel(ctx))
	_ = tx.Close()
	if unknown != nil {
		return w.resolveUnknown(ctx, c, unknown.ours, unknown.unknown)
	}
	return out, err
}

// locked acquires the complete planned lock set, takes Head, samples the
// clock once, rechecks the plan without reading through the store, stages
// and commits. It never closes tx.
func (w *Writer) locked(ctx context.Context, tx driver.WriteTx, c *call, p *plan) (AttestOutcome, *uncertain, error) {
	noop, ok := tx.(driver.NoopCommitter)
	if !ok {
		return AttestOutcome{}, nil, fmt.Errorf("gateattest: the transaction cannot publish a no-op commit: %w", driver.ErrUnsupported)
	}
	states, err := tx.Lock(ctx, p.locks)
	if err != nil {
		return AttestOutcome{}, nil, err
	}
	if len(states) != len(p.locks) {
		return AttestOutcome{}, nil, errors.New("gateattest: the driver did not acquire the complete lock set")
	}
	head, err := tx.Head(ctx)
	if err != nil {
		return AttestOutcome{}, nil, err
	}
	now := w.ports.Clock().UTC()
	if now.IsZero() {
		return AttestOutcome{}, nil, errors.New("gateattest: the clock returned no instant")
	}
	locked, err := lockedStates(states)
	if err != nil {
		return AttestOutcome{}, nil, err
	}
	s, err := w.recheck(ctx, tx, c, p, locked, now)
	if err != nil {
		return AttestOutcome{}, nil, err
	}
	return w.stage(ctx, tx, noop, c, p, s, head, now)
}

// rechecked is the state an attempt rechecked under its locks.
type rechecked struct {
	caller    Caller
	node      NodeState
	admission Admission
}

// recheck runs under the locks after Head and reads nothing through the
// store: the call's receipt, the gate node and its expectations come from
// the transaction's own reads, the authority fence states from the
// acquired locks, and the sealed instance and the caller are guarded at
// their planned generations. The ordered refusals then run again on the
// planned epoch records with the rechecked node and caller. The epoch
// records themselves are guarded or compare-and-set at their planned
// generations when they are staged, so a change since planning fails the
// commit and the attempt replans.
//
// The receipt is checked first, as attempt reads it first: an execution of
// this very request that committed after planning (its locks overlap this
// attempt's, so it can only have committed before they were acquired) has
// moved the gate, consumed the proof or settled the epoch, and any later
// check would refuse its own effects. A receipt found here restarts the
// attempt into the replay path instead.
func (w *Writer) recheck(ctx context.Context, tx driver.WriteTx, c *call, p *plan, locked map[string]driver.LockState, now time.Time) (rechecked, error) {
	prior, err := tx.IdempotencyByKey(ctx, c.principalKey, "", Method, c.req.IdempotencyKey)
	if err != nil {
		return rechecked{}, err
	}
	if prior != nil {
		return rechecked{}, fmt.Errorf("%w: the call's receipt appeared after planning", ErrStale)
	}
	for _, observed := range p.fence {
		key, err := driver.EncodeLockKey(observed.Key)
		if err != nil {
			return rechecked{}, err
		}
		current, ok := locked[key]
		if !ok || current.Present != observed.Present || current.Revision.String() != observed.Revision.String() {
			return rechecked{}, fmt.Errorf("%w: an authority fence fact changed after planning", ErrStale)
		}
	}
	node, found, err := w.ports.GateNode.Read(ctx, tx, c.gate)
	if err != nil {
		return rechecked{}, err
	}
	if !found || node.Kind != nodeKind || node.Type != p.node.Type || node.Project != p.node.Project || node.Unsupported != "" {
		return rechecked{}, fmt.Errorf("%w: the gate node changed after planning", ErrStale)
	}
	if err := checkExpectations(c, node.Revision); err != nil {
		return rechecked{}, err
	}
	if err := w.ports.Instances.Recheck(ctx, tx, c.gate, p.generation); err != nil {
		return rechecked{}, err
	}
	caller, err := w.ports.Principals.Recheck(ctx, tx, p.caller, now)
	if err != nil {
		return rechecked{}, err
	}
	if caller, err = checkCaller(c, caller); err != nil {
		return rechecked{}, err
	}
	if !reflect.DeepEqual(caller.Identity(), p.caller.Identity()) {
		return rechecked{}, fmt.Errorf("%w: the caller's facts changed after planning", ErrStale)
	}
	if err := epochRefusal(c, p, node, p.instance, p.epoch); err != nil {
		return rechecked{}, err
	}
	admission, err := admitCaller(c, p, caller, p.instance, p.epoch.tally)
	if err != nil {
		return rechecked{}, err
	}
	if admission.RequiresPresence != p.presence {
		return rechecked{}, fmt.Errorf("%w: the presence requirement changed after planning", ErrStale)
	}
	return rechecked{caller: caller, node: node, admission: admission}, nil
}

// stage consumes the presence proof, stages the observation, its group
// claim and the tally, evaluates the epoch and, on a terminal outcome,
// stages the gate node transition and the decision; then it commits behind
// the publication fence. It reads nothing through the store: the presence
// port and the principals port decide from their plans, and every epoch
// record is staged or guarded at its planned generation.
func (w *Writer) stage(ctx context.Context, tx driver.WriteTx, noop driver.NoopCommitter, c *call, p *plan, s rechecked, head model.Revision, now time.Time) (AttestOutcome, *uncertain, error) {
	var presence *PresenceReceipt
	if s.admission.RequiresPresence {
		receipt, err := w.ports.Presence.Consume(ctx, tx, p.presencePlan, now)
		if err != nil {
			return AttestOutcome{}, nil, err
		}
		if err := receipt.Validate(); err != nil {
			return AttestOutcome{}, nil, fmt.Errorf("gateattest: the presence port returned an invalid receipt: %w", err)
		}
		receipt = receipt.normalized()
		presence = &receipt
	}
	instance := p.instance
	actorKey, _ := ActorKey(c.by)
	receiptRef := ReceiptRef{Method: Method, PrincipalKey: c.principalKey, IdempotencyKey: c.req.IdempotencyKey}
	observation := Observation{
		Gate: c.gate, Epoch: c.req.Epoch, Statement: c.req.Statement, Arm: ArmSelf, ActorKey: actorKey,
		Identity: s.caller.Identity(), Leaves: s.admission.Leaves, Adverse: s.admission.Adverse,
		Policy: instance.Policy, PolicyDigest: instance.PolicyDigest, WorkloadCommitment: instance.WorkloadCommitment,
		RequestHash: c.hash, Evidence: c.evidence, Presence: presence, SubmittedAt: now, Receipt: receiptRef,
	}
	entry, err := EntryOf(observation)
	if err != nil {
		return AttestOutcome{}, nil, err
	}

	// Earlier positive contributions count only while their contributors
	// are live; vetoes count regardless.
	var earlier []TallyEntry
	if p.epoch.tally != nil {
		earlier = p.epoch.tally.Entries
	}
	live := make([]bool, len(earlier))
	tallied := make([]Tallied, 0, len(earlier)+1)
	for i, e := range earlier {
		if p.positiveEntry(e) {
			contributor, ok := p.contributors[e.Key]
			if !ok {
				return AttestOutcome{}, nil, fmt.Errorf("gateattest: earlier contributor %q was not planned", e.Key)
			}
			if live[i], err = w.ports.Principals.Live(ctx, tx, contributor, now); err != nil {
				return AttestOutcome{}, nil, err
			}
		}
		tallied = append(tallied, e.Tallied(live[i]))
	}
	tallied = append(tallied, entry.Tallied(p.positiveEntry(entry)))
	result, err := Evaluate(p.policy, tallied)
	if errors.Is(err, ErrSharedDomain) {
		return AttestOutcome{}, nil, RefusePrecondition(ReasonPolicyUnsupported)
	}
	if err != nil {
		return AttestOutcome{}, nil, fmt.Errorf("gateattest: evaluate: %w", err)
	}

	tally := Tally{Gate: c.gate, Epoch: c.req.Epoch, Policy: instance.Policy, PolicyDigest: instance.PolicyDigest, WorkloadCommitment: instance.WorkloadCommitment}
	if p.epoch.tally != nil {
		tally = *p.epoch.tally
		tally.Entries = slices.Clone(tally.Entries)
	}
	tally.Entries = append(tally.Entries, entry)

	terminal := result.Outcome != OutcomePending
	resultRevision, status := head, s.node.Status
	var change NodeChange
	var decision *Decision
	var contributors []Identity
	chain := append([]string{}, p.decision.Chain...)
	if terminal {
		action := p.policy.OnSuccess
		if result.Outcome == OutcomeFailure {
			action = p.policy.OnFailure
		}
		from, to, ok := w.ports.Policies.Transition(s.node.Type, action)
		if !ok || !slices.Contains(from, s.node.Status) {
			return AttestOutcome{}, nil, fmt.Errorf("gateattest: the gate workflow cannot run %q from %q", action, s.node.Status)
		}
		revision, err := nextRevision(head)
		if err != nil {
			return AttestOutcome{}, nil, err
		}
		change, err = w.ports.GateNode.Stage(ctx, tx, NodeTransition{
			Gate: c.gate, Action: action, From: s.node.Status, To: to, Method: Method, Revision: revision, Now: now,
			Cause: model.EventCause{Root: c.req.IdempotencyKey, Depth: model.Natural64(0), Chain: []string{}}, Chain: chain,
		})
		if err != nil {
			return AttestOutcome{}, nil, err
		}
		entries := tally.Entries
		observations := make([]DecisionObservation, len(entries))
		for i, e := range entries {
			counted := i == len(entries)-1 && p.positiveEntry(e) || i < len(earlier) && live[i]
			observations[i] = DecisionObservation{TallyEntry: e, Live: counted}
			if i == len(entries)-1 {
				continue
			}
			if result.Outcome == OutcomeSuccess && live[i] || result.Outcome == OutcomeFailure && e.Adverse {
				contributors = append(contributors, e.Identity)
			}
		}
		decision = &Decision{
			Gate: c.gate, Subject: normalizeRef(instance.Subject), Action: instance.Action, Policy: instance.Policy,
			PolicyDigest: instance.PolicyDigest, WorkloadCommitment: instance.WorkloadCommitment, Epoch: c.req.Epoch,
			Outcome: result.Outcome, GateAction: action, FromStatus: s.node.Status, ToStatus: to, Revision: revision,
			DecidedAt: now, Observations: observations, Leaves: result.Leaves,
			Exclusions: decisionExclusions(p.policy, instance.Duties), Receipt: receiptRef,
		}
		tally.Settled, tally.DecisionKey = true, p.keys.decision
		resultRevision, status = revision, to
		set := model.Changeset{Kind: model.ChangesetWrite, Revision: revision, Changes: []model.ChangeRecord{change.Change}, Chain: chain, Events: change.Events}
		if err := set.ValidateEvents(); err != nil {
			return AttestOutcome{}, nil, fmt.Errorf("gateattest: the decision's event plan is invalid: %w", err)
		}
	}

	if err := w.stageRecords(ctx, tx, p, observation, tally, decision); err != nil {
		return AttestOutcome{}, nil, err
	}
	leaves := make([]string, len(s.admission.Leaves))
	for i, counted := range s.admission.Leaves {
		leaves[i] = counted.Leaf
	}
	view := AttestResult{
		Gate: c.gate, Epoch: c.req.Epoch, Revision: resultRevision, Status: status,
		Observation: ResultObservation{Statement: c.req.Statement, Key: p.keys.observation, Leaves: leaves, Presence: presence != nil, SubmittedAt: now},
	}
	if decision != nil {
		view.Decision = &ResultDecision{Outcome: decision.Outcome, Action: decision.GateAction, Key: p.keys.decision, Revision: decision.Revision, DecidedAt: now}
	}
	resultBytes, err := EncodeResult(view)
	if err != nil {
		return AttestOutcome{}, nil, err
	}
	header := driver.ChangesetHeader{
		Incarnation: p.incarnation, Kind: model.ChangesetWrite, Time: now, Principal: c.by, Chain: chain,
		IdempotencyKey: c.req.IdempotencyKey, Method: Method, RequestHash: c.hash,
		Response: model.Commit{Revision: resultRevision, Results: []model.OpResult{{Ref: model.RefByID(c.gate.ID, ""), Revision: resultRevision, Record: resultBytes}}, Warnings: []model.Warning{}},
		LockKeys: LockKeysOf(p.locks),
	}
	if terminal {
		header.Changes = []model.ChangeRecord{change.Change}
		header.Events = model.CloneEventDescriptors(change.Events)
	}
	ticket, err := w.ports.Fence.Begin(ctx, FenceIntent{
		Method: Method, Actor: c.by, Caller: s.caller, Contributors: contributors, Gate: c.gate, Epoch: c.req.Epoch,
		IdempotencyKey: c.req.IdempotencyKey, Terminal: terminal,
	})
	if err != nil {
		return AttestOutcome{}, nil, fenceRefusal(err)
	}
	if isNil(ticket) {
		return AttestOutcome{}, nil, errors.New("gateattest: the fence port began no admission ticket")
	}
	check := &admissionCheck{ticket: ticket}
	fenced := driver.WithWorkflowScopeAuthority(ctx, check.acquire)
	ours := AttestOutcome{Result: resultBytes, Revision: resultRevision}
	if terminal {
		entry, err := tx.Commit(fenced, header)
		if err == nil && entry.Revision.String() != resultRevision.String() {
			err = driver.ErrIndeterminate{IdempotencyKey: c.req.IdempotencyKey}
		}
		if err != nil {
			return unpublished(check, resultBytes, err)
		}
		check.published()
		return ours, nil, nil
	}
	committed, err := noop.CommitNoop(fenced, header)
	if err != nil {
		return unpublished(check, resultBytes, err)
	}
	check.published()
	if len(committed.Results) == 1 && bytes.Equal(committed.Results[0].Record, resultBytes) {
		return ours, nil, nil
	}
	// The store answered with an earlier receipt of the same request, which
	// published nothing of this attempt: replay it.
	record, revision, err := receiptResult(committed, c.gate)
	if err != nil {
		return AttestOutcome{}, nil, err
	}
	return AttestOutcome{Result: record, Replayed: true, Revision: revision}, nil, nil
}

// stageRecords stages the epoch's checkpoint records at the generations
// planning read: the immutable observation and group claim at generation
// zero, the tally at its planned generation, and the decision at generation
// zero on a terminal outcome or a guard of its absence otherwise. A record
// that changed since planning fails the commit with
// driver.ErrCheckpointConflict and the attempt replans. An over-limit tally
// or decision refuses as tally_full.
func (w *Writer) stageRecords(ctx context.Context, tx driver.WriteTx, p *plan, observation Observation, tally Tally, decision *Decision) error {
	epoch := p.epoch
	type write struct {
		key      string
		expected uint64
		encode   func() ([]byte, error)
	}
	writes := []write{
		{p.keys.observation, epoch.observationGen, func() ([]byte, error) { return EncodeObservation(observation) }},
		{p.keys.tally, epoch.tallyGen, func() ([]byte, error) { return EncodeTally(tally) }},
	}
	if p.keys.group != "" {
		actorKey := observation.ActorKey
		group := Group{Gate: observation.Gate, Epoch: observation.Epoch, ActorKey: actorKey, Group: p.statement.ExclusiveGroup,
			Statement: observation.Statement, ObservationKey: p.keys.observation}
		writes = append(writes, write{p.keys.group, epoch.groupGen, func() ([]byte, error) { return EncodeGroup(group) }})
	}
	if decision != nil {
		writes = append(writes, write{p.keys.decision, epoch.decisionGen, func() ([]byte, error) { return EncodeDecision(*decision) }})
	} else if err := w.ports.Storage.Expect(ctx, tx, p.keys.decision, epoch.decisionGen); err != nil {
		return err
	}
	for _, wr := range writes {
		payload, err := wr.encode()
		if errors.Is(err, ErrRecordTooLarge) {
			return RefusePrecondition(ReasonTallyFull)
		}
		if err != nil {
			return err
		}
		if err := w.ports.Storage.Stage(ctx, tx, wr.key, wr.expected, payload); err != nil {
			return err
		}
	}
	return nil
}

// decisionExclusions records every distinct exclusion of the policy with
// the sorted duty keys it compared.
func decisionExclusions(policy Policy, duties []gatestate.Duty) []DecisionExclusion {
	var out []DecisionExclusion
	seen := map[string]bool{}
	for _, pl := range policy.Leaves() {
		for _, ex := range pl.Leaf.Exclude {
			pair := ex.Duty + "\x00" + string(ex.Key)
			if seen[pair] {
				continue
			}
			seen[pair] = true
			keys, _ := DutyKeys(duties, ex.Duty, ex.Key)
			out = append(out, DecisionExclusion{Duty: ex.Duty, Key: ex.Key, Keys: sortedCopy(keys)})
		}
	}
	return out
}

func nextRevision(head model.Revision) (model.Revision, error) {
	n, err := head.Uint64()
	if err != nil || n == math.MaxUint64 {
		return "", refuseWriteConflict()
	}
	return model.Natural64(n + 1), nil
}

// lockedStates indexes the acquired lock states by their encoded key.
func lockedStates(states []driver.LockState) (map[string]driver.LockState, error) {
	out := make(map[string]driver.LockState, len(states))
	for _, state := range states {
		key, err := driver.EncodeLockKey(state.Key)
		if err != nil {
			return nil, err
		}
		out[key] = state
	}
	return out, nil
}

// admissionCheck is the publication fence callback of one commit. The
// driver runs acquire inside its publication boundary, immediately before
// COMMIT; the writer then reports exactly one terminal state to the ticket.
type admissionCheck struct {
	ticket FenceTicket
	mu     sync.Mutex
	ran    bool
	err    error
}

func (a *admissionCheck) acquire(ctx context.Context) error {
	err := a.ticket.Acquire(ctx)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ran = true
	if err != nil && a.err == nil {
		a.err = err
	}
	return err
}

func (a *admissionCheck) state() (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ran, a.err
}

// published reports a confirmed publication. A store that published
// without running the fence callback leaves the admission unproven, so the
// ticket is told the outcome is indeterminate rather than admitted.
func (a *admissionCheck) published() {
	if ran, _ := a.state(); !ran {
		a.ticket.Indeterminate("the store published without running the publication fence")
		return
	}
	a.ticket.Committed()
}

// unpublished handles a failed commit. An uncertain outcome is reported to
// the ticket as indeterminate and returned for resolution once the
// transaction is closed; a determinate failure aborts the ticket and returns
// the fence's refusal or the driver error (conflicts restart the attempt).
func unpublished(a *admissionCheck, ours json.RawMessage, err error) (AttestOutcome, *uncertain, error) {
	if unknown, isUncertain := driver.Indeterminate(err); isUncertain {
		a.ticket.Indeterminate("commit outcome unknown")
		return AttestOutcome{}, &uncertain{ours: ours, unknown: unknown}, nil
	}
	a.ticket.Aborted()
	if _, fenceErr := a.state(); fenceErr != nil {
		return AttestOutcome{}, nil, fenceRefusal(fenceErr)
	}
	return AttestOutcome{}, nil, err
}

// resolveUnknown reads the call's receipt through a fresh snapshot after an
// uncertain commit, once the write transaction is closed. A receipt of this
// request is the committed answer; otherwise the outcome stays unknown.
func (w *Writer) resolveUnknown(ctx context.Context, c *call, ours json.RawMessage, unknown driver.ErrIndeterminate) (AttestOutcome, error) {
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), resolveTimeout)
	defer cancel()
	reader, err := w.reader(rctx)
	if err != nil {
		return AttestOutcome{}, unknown
	}
	defer reader.Close()
	prior, err := reader.IdempotencyByKey(rctx, c.principalKey, "", Method, c.req.IdempotencyKey)
	if err != nil || prior == nil || prior.RequestHash != c.hash || prior.ResponsePending {
		return AttestOutcome{}, unknown
	}
	result, revision, err := receiptResult(prior.Commit, c.gate)
	if err != nil {
		return AttestOutcome{}, unknown
	}
	return AttestOutcome{Result: result, Replayed: !bytes.Equal(result, ours), Revision: revision}, nil
}

// fenceRefusal passes a typed fence refusal through and maps any other
// fence failure to busy; nothing was published.
func fenceRefusal(err error) error {
	var refusal *model.Error
	if errors.As(err, &refusal) {
		return err
	}
	if _, uncertain := driver.Indeterminate(err); uncertain || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return refuseBusy("the publication fence did not admit the attestation")
}

func refuseWriteConflict() error {
	return &model.Error{Message: "gate attestation conflicted with concurrent writes",
		Data: model.ErrorData{Code: "write_conflict", Hint: "retry the same request and idempotency key"}}
}

func refuseBusy(hint string) error {
	return &model.Error{Message: "gate attestation is busy", Data: model.ErrorData{Code: "busy", Hint: hint}}
}

func refuseUnsupported(hint string) error {
	return &model.Error{Message: "gate attestation is unsupported for this gate",
		Data: model.ErrorData{Code: model.CodeUnsupported, Hint: hint}, NotRetryable: true}
}

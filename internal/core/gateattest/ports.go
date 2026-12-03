package gateattest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// The writer reaches principals, presence, authority, the publication fence,
// sealed instances, policies, the gate node and the checkpoint plane only
// through the ports below. The owner composes them from the real leaves;
// every port is mandatory and there is no permit-all default.
//
// V1 forbids store or pool reads inside a write transaction after Lock and
// Head: on PostgreSQL such a read asks the connection pool for another
// connection while the writer holds the store-wide write lock. The ports
// therefore split every protected read in two. A planning call reads before
// the transaction and records the checkpoint generation of every fact it
// relied on; the in-transaction call reads nothing, decides from that
// observation and stages commit-time guards (ExpectCheckpoint) or
// compare-and-set writes (StageCheckpoint) at the observed generations. A
// fact that changed in between fails the commit with
// driver.ErrCheckpointConflict, publishing nothing, and the writer replans.
// Inside the transaction only the transaction's own reads (it is a
// driver.Reader) are allowed.

var (
	// ErrNoPort refuses a composition with a missing port.
	ErrNoPort = errors.New("gateattest: a required port is not configured")
	// ErrStale reports that state read while planning changed before the
	// writer held its locks. Ports wrap it; the writer re-plans from a fresh
	// snapshot instead of refusing.
	ErrStale = errors.New("gateattest: planning state changed before the locks were held")
)

// Clock samples the writer's instant. The writer samples it once per
// attempt, after Head, and uses the UTC value.
type Clock func() time.Time

// Caller is the protected resolution of the authenticated principal at one
// instant: the host-bound issuer, subject and credential, the principal node
// and type, the sponsor or its explicit absence, the generations that fence
// those facts, the eligibility facts (protected fields and memberships) and
// whether the caller holds any authority at all. It never carries a bearer.
// Actor is the authenticated principal exactly as the transport stamped it.
type Caller struct {
	Installation         string
	Issuer               string
	Subject              string
	Kind                 string
	Principal            model.Ref
	PrincipalType        string
	Actor                model.PrincipalRef
	Sponsor              *model.PrincipalRef
	SponsorPresent       bool
	CredentialID         string
	CredentialGeneration uint64
	BindingGeneration    uint64
	IssuerGeneration     uint64
	NodeGeneration       uint64
	SponsorGeneration    uint64
	SessionGeneration    uint64
	// Session is the issuer session identifier, in memory only; records
	// keep SessionGeneration and never the identifier.
	Session   string
	ExpiresAt time.Time
	Fields    map[string]Scalar
	MemberOf  []model.Ref
	// Active is false for a zero-authority caller, with a Reason.
	Active bool
	Reason string
	// Observed records, by checkpoint key, the generation of every fact that
	// decided the caller when the principals port resolved it (zero is an
	// observed absence). The writer never interprets it: Recheck guards
	// exactly these generations inside the write transaction.
	Observed map[string]uint64
}

// Validate checks a resolved caller. An inactive caller needs only a valid
// actor and a reason; an active one needs every fact.
func (c Caller) Validate() error {
	if _, ok := ActorKey(c.Actor); !ok || c.Actor.Validate() != nil {
		return errors.New("caller actor is not a valid principal")
	}
	if err := validateObserved(c.Observed); err != nil {
		return fmt.Errorf("caller %v", err)
	}
	if !c.Active {
		if !validOpaque(c.Reason, maxOpaqueBytes) {
			return errors.New("an inactive caller states its reason")
		}
		return nil
	}
	if c.Reason != "" {
		return errors.New("an active caller has no inactivity reason")
	}
	if err := c.Identity().Validate(); err != nil {
		return err
	}
	if c.Actor.Sponsor != nil {
		stamped, _ := ActorKey(*c.Actor.Sponsor)
		if c.Sponsor == nil {
			return errors.New("the authenticated actor names a sponsor the caller lacks")
		}
		if resolved, _ := ActorKey(*c.Sponsor); resolved != stamped {
			return errors.New("the caller's sponsor is not the authenticated actor's sponsor")
		}
	}
	for _, name := range sortedKeys(c.Fields) {
		if !validKey(name) {
			return fmt.Errorf("caller field %q is not a valid key", name)
		}
		if err := c.Fields[name].Validate(); err != nil {
			return fmt.Errorf("caller field %q: %v", name, err)
		}
	}
	for _, ref := range c.MemberOf {
		if err := branchZeroNode(ref); err != nil {
			return fmt.Errorf("caller membership %v", err)
		}
	}
	return nil
}

// Facts are the caller's admission facts for Admit.
func (c Caller) Facts() Facts {
	fields := make(map[string]Scalar, len(c.Fields))
	for name, value := range c.Fields {
		fields[name] = value
	}
	return Facts{Actor: BarePrincipal(c.Actor), Installation: c.Installation, Issuer: c.Issuer,
		PrincipalType: c.PrincipalType, Fields: fields, MemberOf: append([]model.Ref(nil), c.MemberOf...)}
}

// Identity is the persisted, credential-free subset of the caller that an
// observation records: who attested, through which issuer binding and
// credential, at which fact generations. A later liveness recheck of the
// contribution re-resolves exactly these facts.
func (c Caller) Identity() Identity {
	id := Identity{
		Installation: c.Installation, Issuer: c.Issuer, Subject: c.Subject, Kind: c.Kind,
		Principal: normalizeRef(c.Principal), PrincipalType: c.PrincipalType,
		Actor: BarePrincipal(c.Actor), SponsorPresent: c.SponsorPresent, CredentialID: c.CredentialID,
		CredentialGeneration: c.CredentialGeneration, BindingGeneration: c.BindingGeneration,
		IssuerGeneration: c.IssuerGeneration, NodeGeneration: c.NodeGeneration,
		SponsorGeneration: c.SponsorGeneration, SessionGeneration: c.SessionGeneration,
		ExpiresAt: c.ExpiresAt.UTC(),
	}
	if c.Sponsor != nil {
		sponsor := BarePrincipal(*c.Sponsor)
		id.Sponsor = &sponsor
	}
	return id
}

// BarePrincipal is p's kind and ID only, without sponsor or caveats.
func BarePrincipal(p model.PrincipalRef) model.PrincipalRef {
	return model.PrincipalRef{Kind: p.Kind, ID: p.ID}
}

// Identity is the persisted form of a resolved caller (see Caller.Identity).
// Actor and Sponsor are bare principals.
type Identity struct {
	Installation         string              `json:"installation"`
	Issuer               string              `json:"issuer"`
	Subject              string              `json:"subject"`
	Kind                 string              `json:"kind"`
	Principal            model.Ref           `json:"principal"`
	PrincipalType        string              `json:"principalType"`
	Actor                model.PrincipalRef  `json:"actor"`
	Sponsor              *model.PrincipalRef `json:"sponsor,omitempty"`
	SponsorPresent       bool                `json:"sponsorPresent"`
	CredentialID         string              `json:"credentialId"`
	CredentialGeneration uint64              `json:"credentialGeneration"`
	BindingGeneration    uint64              `json:"bindingGeneration"`
	IssuerGeneration     uint64              `json:"issuerGeneration"`
	NodeGeneration       uint64              `json:"nodeGeneration"`
	SponsorGeneration    uint64              `json:"sponsorGeneration"`
	SessionGeneration    uint64              `json:"sessionGeneration"`
	ExpiresAt            time.Time           `json:"expiresAt"`
}

// Validate checks a persisted identity.
func (id Identity) Validate() error {
	for name, value := range map[string]string{"installation": id.Installation, "issuer": id.Issuer, "subject": id.Subject, "credentialId": id.CredentialID} {
		if !validText(value) {
			return fmt.Errorf("identity %s is required plain text of at most %d bytes", name, MaxKeyBytes)
		}
	}
	if err := branchZeroNode(id.Principal); err != nil {
		return fmt.Errorf("identity principal %v", err)
	}
	if !validKey(id.PrincipalType) {
		return fmt.Errorf("identity principal type %q is not a valid key", id.PrincipalType)
	}
	if !bare(id.Actor) {
		return errors.New("identity actor must be a bare principal with an actor key")
	}
	if id.Kind != id.Actor.Kind {
		return fmt.Errorf("identity kind %q is not the actor's kind %q", id.Kind, id.Actor.Kind)
	}
	if id.SponsorPresent != (id.Sponsor != nil) {
		return errors.New("identity sponsor presence disagrees with its sponsor")
	}
	if id.Sponsor != nil && !bare(*id.Sponsor) {
		return errors.New("identity sponsor must be a bare principal with an actor key")
	}
	if id.CredentialGeneration == 0 || id.BindingGeneration == 0 || id.IssuerGeneration == 0 || id.NodeGeneration == 0 {
		return errors.New("identity credential, binding, issuer and node generations are positive")
	}
	return nil
}

// ActorKey is the counted key of the identity's actor.
func (id Identity) ActorKey() (string, bool) { return ActorKey(id.Actor) }

// PersonKey resolves the person the identity stands for (see PersonKey).
func (id Identity) PersonKey() (string, bool) { return PersonKey(id.Actor, id.Sponsor) }

func (id Identity) normalized() Identity {
	id.Principal = normalizeRef(id.Principal)
	id.ExpiresAt = id.ExpiresAt.UTC()
	return id
}

func bare(p model.PrincipalRef) bool {
	_, ok := ActorKey(p)
	return ok && p.Sponsor == nil && len(p.Caveats) == 0
}

// Principals resolves and fences the authenticated caller and earlier
// contributors through the protected principal registry.
type Principals interface {
	// Resolve maps the authenticated principal to its Caller at now, before
	// any write transaction, recording the generation of every deciding fact
	// in Caller.Observed. The host's verified credential reaches it through
	// ctx, never through request params. A zero-authority caller is
	// Active=false with a Reason and a nil error; storage failures are
	// errors.
	Resolve(ctx context.Context, by model.PrincipalRef, now time.Time) (Caller, error)
	// LockRequests returns share read-fact locks on every fact that decides
	// the caller.
	LockRequests(caller Caller) ([]driver.LockRequest, error)
	// Recheck runs inside tx after Lock and Head and reads nothing. A caller
	// resolved inactive, or expired at now, returns Active=false with a
	// Reason and stages nothing. Otherwise it stages commit-time guards on
	// exactly caller.Observed and returns the caller; it never stages a
	// write.
	Recheck(ctx context.Context, tx driver.WriteTx, caller Caller, now time.Time) (Caller, error)
	// Contributor resolves, before any write transaction, the current state
	// of an earlier contributor from its persisted identity, recording the
	// generation of every deciding fact in Contributor.Observed.
	//
	// V1 rechecks a stored positive only for being active, unexpired and the
	// same identity it recorded. Its eligibility is recorded at submission
	// and never re-evaluated: a change of membership (member_of), of a
	// protected field or of an attest grant after submission leaves the
	// stored positive counting, at settlement and at consumption, because
	// Contributor carries no current fields, memberships or leaf context.
	// Re-running leaf admission for every counted leaf under guards is a
	// precondition of the B0 freeze (authority §§2-3: changed eligibility
	// disqualifies the dependent positive).
	Contributor(ctx context.Context, identity Identity, now time.Time) (Contributor, error)
	// IdentityLockRequests returns share read-fact locks on the facts that
	// decide an earlier contributor's persisted identity.
	IdentityLockRequests(identity Identity) ([]driver.LockRequest, error)
	// Live runs inside tx after Lock and Head and reads nothing: it stages
	// commit-time guards on exactly contributor.Observed and reports whether
	// the contribution is still live at now (active and unexpired).
	//
	// V1 liveness is present-state only: neither Contributor nor Live asks
	// whether the contribution stayed live since it was submitted, and no
	// adapter compares the generations the Identity recorded. A contributor
	// deactivated (or whose binding, credential or issuer was retired)
	// after it attested and then made active again with the same identity
	// counts again, so a deactivate-and-reactivate cycle brings its stored
	// positive back, at settlement and at consumption (AT7-continuity-gap
	// pins this on both engines). Authority §3 requires a remove/re-add to
	// end the lifetime durably, including one a net-identical projection
	// hides, while a generation change alone has no effect, so a plain
	// generation comparison would refuse too much. Before the B0 freeze the
	// registry keeps a per-principal lapse epoch that advances only on
	// deactivation, revocation, retirement or lost eligibility, Identity
	// records it at submission, and Contributor reports the contribution
	// inactive once it moved.
	Live(ctx context.Context, tx driver.WriteTx, contributor Contributor, now time.Time) (bool, error)
}

// Contributor is the planning-time state of an earlier contributor: the
// persisted identity it was resolved from, whether it still holds
// authority (Reason says why not), when its authority ends, and the
// generation of every fact that decided it. Only the principals port
// interprets Observed.
type Contributor struct {
	Identity  Identity
	Active    bool
	Reason    string
	ExpiresAt time.Time
	Observed  map[string]uint64
}

// Validate checks a contributor state: a valid identity, a reason exactly
// when inactive, and valid observed checkpoint keys.
func (c Contributor) Validate() error {
	if err := c.Identity.Validate(); err != nil {
		return fmt.Errorf("contributor identity: %v", err)
	}
	if c.Active != (c.Reason == "") || c.Reason != "" && !validOpaque(c.Reason, maxOpaqueBytes) {
		return errors.New("an inactive contributor, and only an inactive one, states its reason")
	}
	if c.Active && c.ExpiresAt.IsZero() {
		return errors.New("an active contributor states when its authority ends")
	}
	if err := validateObserved(c.Observed); err != nil {
		return fmt.Errorf("contributor %v", err)
	}
	return nil
}

// validateObserved requires every observed fact to be a valid checkpoint
// key.
func validateObserved(observed map[string]uint64) error {
	for key := range observed {
		if err := driver.ValidateCheckpointKey(key); err != nil {
			return fmt.Errorf("observed fact %q is not a checkpoint key: %v", key, err)
		}
	}
	return nil
}

// PresenceGate binds a presence proof to one gate statement.
type PresenceGate struct {
	Ref            model.Ref
	Epoch          uint64
	Statement      string
	PolicyDigest   string
	WorkloadDigest string
}

// PresenceRequest is the exact operation a presence proof must be bound to:
// the method, the request params (the presence track digests them without
// humanPresence and _meta), the idempotency key, the gate statement and the
// resolved caller.
type PresenceRequest struct {
	Method         string
	Params         json.RawMessage
	IdempotencyKey string
	Gate           PresenceGate
	Caller         Caller
}

// PresenceReceipt is the credential-free record of one consumed presence
// proof, stored on the observation. ChallengeKey is the protected key of
// the challenge, a digest that never reveals the challenge handle.
type PresenceReceipt struct {
	ChallengeKey  string    `json:"challengeKey"`
	BindingDigest string    `json:"bindingDigest"`
	Verifier      string    `json:"verifier"`
	ConfirmedAt   time.Time `json:"confirmedAt"`
	ConsumedAt    time.Time `json:"consumedAt"`
	UserPresent   bool      `json:"userPresent"`
	UserVerified  bool      `json:"userVerified"`
}

// Validate checks a presence receipt. A proof without user presence proves
// nothing and is refused.
func (r PresenceReceipt) Validate() error {
	if !validOpaque(r.ChallengeKey, maxOpaqueBytes) {
		return errors.New("presence challenge key is required")
	}
	if !isDigest(r.BindingDigest) {
		return errors.New("presence binding digest is not 64 lowercase hex characters")
	}
	if !validText(r.Verifier) {
		return errors.New("presence verifier is required")
	}
	if r.ConfirmedAt.IsZero() || r.ConsumedAt.IsZero() || r.ConsumedAt.Before(r.ConfirmedAt) {
		return errors.New("presence is confirmed, then consumed")
	}
	if !r.UserPresent {
		return errors.New("presence receipt does not show a present user")
	}
	return nil
}

func (r PresenceReceipt) normalized() PresenceReceipt {
	r.ConfirmedAt = r.ConfirmedAt.UTC()
	r.ConsumedAt = r.ConsumedAt.UTC()
	return r
}

// PresencePlan is the presence port's pre-transaction observation of one
// challenge consumption. The writer only merges its lock requests (the
// update lock on the challenge and share locks on the facts its binding
// names) into its single lock set and hands the plan back to Consume.
type PresencePlan interface {
	LockRequests() []driver.LockRequest
}

// Presence consumes host-issued presence proofs inside the writer's
// transaction.
type Presence interface {
	// Plan runs before the write transaction: it validates the handle,
	// observes the challenge and the facts its binding names for exactly
	// want, and records their generations. Its typed human_presence_required
	// refusals (for example an unknown handle) pass through the writer
	// unchanged.
	Plan(ctx context.Context, challengeID string, want PresenceRequest) (PresencePlan, error)
	// Consume runs inside tx after Lock and Head and reads nothing: it
	// decides from the plan at now that the challenge is confirmed,
	// unconsumed, unexpired and bound to exactly the planned request, then
	// stages the consumed mark at the planned generation and guards on the
	// planned facts, to publish atomically with tx's commit. Its typed
	// human_presence_required refusals pass through the writer unchanged.
	Consume(ctx context.Context, tx driver.WriteTx, plan PresencePlan, now time.Time) (PresenceReceipt, error)
}

// AttestTarget is the host-derived subject of one attest decision. Project
// is the gate node's project as its record stores it; the authority adapter
// maps it to its scope form.
type AttestTarget struct {
	Gate      model.Ref
	Subject   model.Ref
	GateType  string
	Project   string
	Policy    string
	Statement string
	Issuer    string
}

// AuthorityDecision is one authority answer. Visible says whether the
// caller may know the gate exists; Permit whether it holds the attest right
// for the target. Fence lists, sorted and duplicate-free, the lock keys
// whose committed state the answer depends on: the writer observes them on
// the planning snapshot, share-locks them and requires the same state
// under its locks. Chain is the decision's authorization chain.
type AuthorityDecision struct {
	Permit  bool
	Visible bool
	Fence   []driver.LockKey
	Chain   []string
}

// Validate checks the fence keys and chain of a decision.
func (d AuthorityDecision) Validate() error {
	if err := driver.ValidateLockKeys(d.Fence); err != nil {
		return fmt.Errorf("authority fence: %v", err)
	}
	for _, link := range d.Chain {
		if !validOpaque(link, maxOpaqueBytes) {
			return errors.New("authority chain members are plain text")
		}
	}
	return nil
}

// Authority decides the attest right through the real authorization chain.
type Authority interface {
	Decide(ctx context.Context, snapshot driver.Reader, by model.PrincipalRef, target AttestTarget) (AuthorityDecision, error)
}

// FenceIntent declares the commit a fenced writer is about to make: the
// executing caller and, on a terminal commit, the identities of the earlier
// contributors whose observations the decision counts.
//
// The fence enforces the caller's own stop keys, the ones the host derives
// from this request's credential: a stopped caller is refused at its own
// commit. Contributors is informational in V1 and no fence refuses on it.
// Authority §3 (generalized-ontology-authority.md) separates two kinds of
// stop on an earlier contributor:
//
//   - An ordinary logout, natural session expiry, clean owner turnover or
//     self-stop ends that session's later admissions, but must not
//     disqualify a positive it already recorded unless the counting leaf
//     sets require_live_session (the V1 writer refuses such a policy as
//     policy_unsupported). A fence must never refuse on such a key.
//   - A credential, binding or issuer revocation, a revoked actor, changed
//     eligibility or a verified session compromise disqualifies the
//     dependent positive at settlement and at every later use.
//
// V1 does not enforce the second kind for contributors: a persisted
// Identity carries no stop key a fence could match, and a stop leaves the
// principal registry credential active, so only a contributor the registry
// retires or whose credential expires stops counting (Principals.Contributor
// and Live). The owner decision on adapter request R5 records this as a
// HOLD for qualification slice D. Before the B0 freeze, revocation-kind
// stops either reach the registry liveness Live checks, or this intent
// gains revocation-kind keys filled by trusted composition.
type FenceIntent struct {
	Method         string
	Actor          model.PrincipalRef
	Caller         Caller
	Contributors   []Identity
	Gate           model.Ref
	Epoch          uint64
	IdempotencyKey string
	Terminal       bool
}

// FenceTicket holds one admission. Acquire runs inside the driver's
// publication boundary immediately before COMMIT; the writer then calls
// exactly one of Committed, Aborted or Indeterminate.
type FenceTicket interface {
	Acquire(ctx context.Context) error
	Committed()
	Aborted()
	Indeterminate(reason string)
}

// Fence admits protected commits against the owner's stop set.
type Fence interface {
	Begin(ctx context.Context, intent FenceIntent) (FenceTicket, error)
}

// Instances reads the sealed gate instances the ordinary track writes at
// subject creation in the checkpoint plane. Sealed instances and subject
// indexes are immutable once written.
type Instances interface {
	// LockRequests returns the share read-fact locks on gate's instance.
	LockRequests(gate model.Ref) ([]driver.LockRequest, error)
	// Instance reads gate's sealed instance before any write transaction,
	// with its checkpoint generation (zero when absent).
	Instance(ctx context.Context, gate model.Ref) (gatestate.Instance, uint64, bool, error)
	// Recheck runs inside tx after Lock and Head and reads nothing: it
	// stages a commit-time guard that gate's instance is still at
	// generation.
	Recheck(ctx context.Context, tx driver.WriteTx, gate model.Ref, generation uint64) error
	// ForSubject resolves the sealed gate and epoch of one obligated subject
	// action through the subject index, before any write transaction.
	ForSubject(ctx context.Context, subject model.Ref, action string) (SubjectGate, bool, error)
	// SubjectLockRequests returns the share read-fact locks on the subject
	// index of subject.
	SubjectLockRequests(subject model.Ref) ([]driver.LockRequest, error)
	// RecheckSubject runs inside tx after Lock and Head and reads nothing:
	// it stages a commit-time guard that subject's index is still at
	// generation.
	RecheckSubject(ctx context.Context, tx driver.WriteTx, subject model.Ref, generation uint64) error
}

// SubjectGate is the sealed gate of one obligated subject action as the
// subject index names it, with the index's checkpoint generation.
type SubjectGate struct {
	Gate       model.Ref
	Epoch      uint64
	Generation uint64
}

// Policies resolves sealed policies and gate workflow transitions.
type Policies interface {
	// Policy returns the policy registered under name only when its
	// canonical digest is digest.
	Policy(name, digest string) (Policy, bool)
	// Transition returns the source statuses and target status of a gate
	// type's workflow action.
	Transition(gateType, action string) (from []string, to string, ok bool)
}

// StaticPolicies is the production Policies value.
var _ Policies = (*StaticPolicies)(nil)

// NodeState is the gate node as a graph read sees it. Unsupported is empty
// when the port can transition the node; otherwise it names the node shape
// the port cannot settle, and the writer refuses the gate after its
// authority decision, before anything is staged.
type NodeState struct {
	Ref         model.Ref
	Kind        string
	Type        string
	Project     string
	Status      string
	Revision    model.Revision
	Unsupported string
}

// NodeTransition moves a gate node by one workflow action inside the
// protected commit that seals the decision. Revision is the revision that
// commit publishes; Cause and Chain are the event provenance.
type NodeTransition struct {
	Gate     model.Ref
	Action   string
	From     string
	To       string
	Method   string
	Revision model.Revision
	Now      time.Time
	Cause    model.EventCause
	Chain    []string
}

// NodeChange is the staged change record and its canonical event plan.
type NodeChange struct {
	Change model.ChangeRecord
	Events []model.EventDescriptor
}

// GateNode reads and transitions the gate node, an ordinary graph record.
type GateNode interface {
	// LockRequests returns the locks a transition of gate needs: its record
	// for update and every sentinel and derived row the transition touches.
	LockRequests(gate model.Ref) ([]driver.LockRequest, error)
	// Read reads gate at r's snapshot (a planning reader or the write
	// transaction); false when absent.
	Read(ctx context.Context, r driver.Reader, gate model.Ref) (NodeState, bool, error)
	// Stage stages the transition inside tx under those locks.
	Stage(ctx context.Context, tx driver.WriteTx, t NodeTransition) (NodeChange, error)
}

// Storage is the checkpoint plane under the host-owned gate namespace: lock
// planning, planning reads and staged guards and compare-and-set writes
// that publish atomically with the writer's own commit. It has no read
// inside a write transaction. It refuses keys outside KeyPrefix.
type Storage interface {
	// LockRequest returns the read-fact lock request of one gate key.
	LockRequest(key string, mode driver.LockMode) (driver.LockRequest, error)
	// Peek loads the latest committed checkpoint before any write
	// transaction, for planning only. Generation zero is an observed
	// absence.
	Peek(ctx context.Context, key string) (driver.Checkpoint, error)
	// Expect stages a commit-time guard that key is still at generation.
	Expect(ctx context.Context, tx driver.WriteTx, key string, generation uint64) error
	// Stage stages a compare-and-set of key from expected to expected+1
	// with payload, published atomically with tx's commit.
	Stage(ctx context.Context, tx driver.WriteTx, key string, expected uint64, payload []byte) error
}

// Ports is the complete composition of the writer. Every port is mandatory.
type Ports struct {
	Principals Principals
	Presence   Presence
	Authority  Authority
	Fence      Fence
	Instances  Instances
	Policies   Policies
	GateNode   GateNode
	Storage    Storage
	Clock      Clock
}

// Validate refuses a composition with any nil port, including a typed nil
// pointer or function behind an interface, so no default can stand in for
// a missing port.
func (p Ports) Validate() error {
	var missing []string
	for _, port := range []struct {
		name  string
		value any
	}{
		{"Principals", p.Principals}, {"Presence", p.Presence}, {"Authority", p.Authority}, {"Fence", p.Fence},
		{"Instances", p.Instances}, {"Policies", p.Policies}, {"GateNode", p.GateNode}, {"Storage", p.Storage},
		{"Clock", p.Clock},
	} {
		if isNil(port.value) {
			missing = append(missing, port.name)
		}
	}
	if len(missing) != 0 {
		return fmt.Errorf("%w: %s", ErrNoPort, strings.Join(missing, ", "))
	}
	return nil
}

func isNil(value any) bool {
	if value == nil {
		return true
	}
	v := reflect.ValueOf(value)
	switch v.Kind() {
	case reflect.Pointer, reflect.Func, reflect.Map, reflect.Slice, reflect.Chan, reflect.Interface:
		return v.IsNil()
	}
	return false
}

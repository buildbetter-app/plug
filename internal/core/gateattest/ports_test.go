package gateattest

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// unusedPort satisfies every port interface for composition checks only.
// Each method refuses, so it can never stand in for a real port.
type unusedPort struct{}

var errUnusedPort = errors.New("composition check port: not callable")

func (unusedPort) Resolve(context.Context, model.PrincipalRef, time.Time) (Caller, error) {
	return Caller{}, errUnusedPort
}
func (unusedPort) LockRequests(Caller) ([]driver.LockRequest, error) { return nil, errUnusedPort }
func (unusedPort) Recheck(context.Context, driver.WriteTx, Caller, time.Time) (Caller, error) {
	return Caller{}, errUnusedPort
}
func (unusedPort) Contributor(context.Context, Identity, time.Time) (Contributor, error) {
	return Contributor{}, errUnusedPort
}
func (unusedPort) IdentityLockRequests(Identity) ([]driver.LockRequest, error) {
	return nil, errUnusedPort
}
func (unusedPort) Live(context.Context, driver.WriteTx, Contributor, time.Time) (bool, error) {
	return false, errUnusedPort
}

type unusedPresence struct{}

func (unusedPresence) Plan(context.Context, string, PresenceRequest) (PresencePlan, error) {
	return nil, errUnusedPort
}
func (unusedPresence) Consume(context.Context, driver.WriteTx, PresencePlan, time.Time) (PresenceReceipt, error) {
	return PresenceReceipt{}, errUnusedPort
}

type unusedAuthority struct{}

func (unusedAuthority) Decide(context.Context, driver.Reader, model.PrincipalRef, AttestTarget) (AuthorityDecision, error) {
	return AuthorityDecision{}, errUnusedPort
}

type unusedFence struct{}

func (*unusedFence) Begin(context.Context, FenceIntent) (FenceTicket, error) {
	return nil, errUnusedPort
}

type unusedInstances struct{}

func (unusedInstances) LockRequests(model.Ref) ([]driver.LockRequest, error) {
	return nil, errUnusedPort
}
func (unusedInstances) Instance(context.Context, model.Ref) (gatestate.Instance, uint64, bool, error) {
	return gatestate.Instance{}, 0, false, errUnusedPort
}
func (unusedInstances) Recheck(context.Context, driver.WriteTx, model.Ref, uint64) error {
	return errUnusedPort
}
func (unusedInstances) ForSubject(context.Context, model.Ref, string) (SubjectGate, bool, error) {
	return SubjectGate{}, false, errUnusedPort
}
func (unusedInstances) SubjectLockRequests(model.Ref) ([]driver.LockRequest, error) {
	return nil, errUnusedPort
}
func (unusedInstances) RecheckSubject(context.Context, driver.WriteTx, model.Ref, uint64) error {
	return errUnusedPort
}

type unusedNode struct{}

func (unusedNode) LockRequests(model.Ref) ([]driver.LockRequest, error) { return nil, errUnusedPort }
func (unusedNode) Read(context.Context, driver.Reader, model.Ref) (NodeState, bool, error) {
	return NodeState{}, false, errUnusedPort
}
func (unusedNode) Stage(context.Context, driver.WriteTx, NodeTransition) (NodeChange, error) {
	return NodeChange{}, errUnusedPort
}

type unusedStorage struct{}

func (unusedStorage) LockRequest(string, driver.LockMode) (driver.LockRequest, error) {
	return driver.LockRequest{}, errUnusedPort
}
func (unusedStorage) Peek(context.Context, string) (driver.Checkpoint, error) {
	return driver.Checkpoint{}, errUnusedPort
}
func (unusedStorage) Expect(context.Context, driver.WriteTx, string, uint64) error {
	return errUnusedPort
}
func (unusedStorage) Stage(context.Context, driver.WriteTx, string, uint64, []byte) error {
	return errUnusedPort
}

func completePorts() Ports {
	return Ports{Principals: unusedPort{}, Presence: unusedPresence{}, Authority: unusedAuthority{}, Fence: &unusedFence{},
		Instances: unusedInstances{}, Policies: DeployReviewPolicies(), GateNode: unusedNode{}, Storage: unusedStorage{},
		Clock: func() time.Time { return at0() }}
}

func TestPortsValidate(t *testing.T) {
	if err := completePorts().Validate(); err != nil {
		t.Fatalf("complete composition refused: %v", err)
	}
	for name, mutate := range map[string]func(*Ports){
		"Principals": func(p *Ports) { p.Principals = nil },
		"Presence":   func(p *Ports) { p.Presence = nil },
		"Authority":  func(p *Ports) { p.Authority = nil },
		"Fence":      func(p *Ports) { p.Fence = nil },
		"Instances":  func(p *Ports) { p.Instances = nil },
		"Policies":   func(p *Ports) { p.Policies = nil },
		"GateNode":   func(p *Ports) { p.GateNode = nil },
		"Storage":    func(p *Ports) { p.Storage = nil },
		"Clock":      func(p *Ports) { p.Clock = nil },
	} {
		p := completePorts()
		mutate(&p)
		err := p.Validate()
		if !errors.Is(err, ErrNoPort) || !strings.HasSuffix(err.Error(), ": "+name) {
			t.Errorf("nil %s: %v", name, err)
		}
	}
	// A typed nil behind an interface is still missing.
	typed := completePorts()
	typed.Policies = (*StaticPolicies)(nil)
	typed.Fence = (*unusedFence)(nil)
	if err := typed.Validate(); !errors.Is(err, ErrNoPort) || !strings.HasSuffix(err.Error(), ": Fence, Policies") {
		t.Errorf("typed nil ports: %v", err)
	}
	if err := (Ports{}).Validate(); !errors.Is(err, ErrNoPort) ||
		!strings.HasSuffix(err.Error(), ": Principals, Presence, Authority, Fence, Instances, Policies, GateNode, Storage, Clock") {
		t.Errorf("empty composition: %v", err)
	}
}

func activeCaller() Caller {
	return Caller{Installation: InstallationProduction, Issuer: IssuerPeople, Subject: "people|reviewer", Kind: "user",
		Principal: model.RefByID("principal-reviewer", ""), PrincipalType: PrincipalTypeHuman,
		Actor:        model.PrincipalRef{Kind: "user", ID: "reviewer", Caveats: map[string]any{"session": "interactive"}},
		CredentialID: "cred-reviewer-1", CredentialGeneration: 3, BindingGeneration: 2, IssuerGeneration: 1, NodeGeneration: 4,
		Session: "session-opaque-1", SessionGeneration: 0, ExpiresAt: time.Date(2026, 12, 3, 1, 0, 0, 0, time.FixedZone("plus1", 3600)),
		Fields:   map[string]Scalar{FieldEmployment: StringScalar(EmploymentCurrent)},
		MemberOf: []model.Ref{model.RefByID("0000000002", "")}, Active: true}
}

func sponsoredCaller() Caller {
	sponsor := user("reviewer")
	c := activeCaller()
	c.Subject, c.Kind, c.PrincipalType = "people|author-bot", "agent", "agent"
	c.Principal = nodeRef("principal-author-bot")
	c.Actor = model.PrincipalRef{Kind: "agent", ID: "author-bot", Sponsor: &sponsor}
	c.Sponsor, c.SponsorPresent, c.SponsorGeneration = &model.PrincipalRef{Kind: "user", ID: "reviewer"}, true, 4
	c.CredentialID = "cred-author-bot"
	return c
}

func TestPortsCaller(t *testing.T) {
	c := activeCaller()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	id := c.Identity()
	want := reviewerIdentity()
	want.ExpiresAt = time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	if !reflect.DeepEqual(id, want) {
		t.Errorf("Identity() =\n%+v\nwant\n%+v", id, want)
	}
	if err := id.Validate(); err != nil {
		t.Error(err)
	}
	// The identity drops the caveats and the session identifier.
	if id.Actor.Caveats != nil || strings.Contains(string(mustJSON(t, id)), "session-opaque-1") {
		t.Errorf("identity keeps in-memory caller detail: %s", mustJSON(t, id))
	}
	facts := c.Facts()
	if !reflect.DeepEqual(facts.Actor, BarePrincipal(c.Actor)) || facts.Issuer != IssuerPeople || facts.Installation != InstallationProduction ||
		facts.PrincipalType != PrincipalTypeHuman || !reflect.DeepEqual(facts.Fields, c.Fields) || !reflect.DeepEqual(facts.MemberOf, c.MemberOf) {
		t.Errorf("Facts() = %+v", facts)
	}
	facts.Fields[FieldEmployment] = StringScalar("former")
	if c.Fields[FieldEmployment] != StringScalar(EmploymentCurrent) {
		t.Error("Facts shares the caller's field map")
	}
	// The caller's facts drive admission directly.
	if a, err := Admit(DeployReview(), StatementApprove, c.Facts(), authoredBy(user("author"), nil), true); err != nil || !a.Admitted() {
		t.Errorf("admission from caller facts: %+v, %v", a, err)
	}

	s := sponsoredCaller()
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	sid := s.Identity()
	if sid.Sponsor == nil || !reflect.DeepEqual(*sid.Sponsor, user("reviewer")) || !sid.SponsorPresent || !reflect.DeepEqual(sid.Actor, agent("author-bot")) {
		t.Errorf("sponsored identity = %+v", sid)
	}
	if key, ok := sid.PersonKey(); !ok || key != "user:reviewer" {
		t.Errorf("sponsored person key %q, %v", key, ok)
	}
	if key, ok := sid.ActorKey(); !ok || key != "agent:author-bot" {
		t.Errorf("sponsored actor key %q, %v", key, ok)
	}

	inactive := Caller{Actor: user("retired"), Reason: "binding_inactive"}
	if err := inactive.Validate(); err != nil {
		t.Errorf("an inactive caller with a reason: %v", err)
	}
	for name, mutate := range map[string]func(*Caller){
		"inactive without reason":      func(c *Caller) { c.Active = false },
		"active with reason":           func(c *Caller) { c.Reason = "binding_inactive" },
		"invalid actor":                func(c *Caller) { c.Actor = model.PrincipalRef{Kind: "robot", ID: "r"} },
		"kind mismatch":                func(c *Caller) { c.Kind = "service" },
		"no installation":              func(c *Caller) { c.Installation = "" },
		"key ref principal":            func(c *Caller) { c.Principal = model.RefByKey("principal-reviewer") },
		"principal type":               func(c *Caller) { c.PrincipalType = "" },
		"credential id":                func(c *Caller) { c.CredentialID = "" },
		"credential generation":        func(c *Caller) { c.CredentialGeneration = 0 },
		"node generation":              func(c *Caller) { c.NodeGeneration = 0 },
		"sponsor flag without sponsor": func(c *Caller) { c.SponsorPresent = true },
		"invalid field name":           func(c *Caller) { c.Fields["employ ment"] = StringScalar("x") },
		"invalid field literal":        func(c *Caller) { c.Fields[FieldEmployment] = Scalar{Kind: ScalarBoolean, Value: "yes"} },
		"key ref membership":           func(c *Caller) { c.MemberOf = []model.Ref{model.RefByKey("team")} },
		"branch membership":            func(c *Caller) { c.MemberOf = []model.Ref{model.RefByID("0000000002", "1")} },
		"stamped sponsor unresolved": func(c *Caller) {
			sponsor := user("reviewer")
			c.Actor.Sponsor = &sponsor
		},
	} {
		c := activeCaller()
		mutate(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	other := sponsoredCaller()
	other.Sponsor = &model.PrincipalRef{Kind: "user", ID: "someone-else"}
	if err := other.Validate(); err == nil {
		t.Error("a sponsor other than the authenticated actor's sponsor was accepted")
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	return encode(t, v)
}

// TestPortsObservedFacts pins the planning observations the principals port
// hands back to its in-transaction calls: the writer never interprets them,
// the caller's identity never includes them, and only checkpoint keys are
// accepted.
func TestPortsObservedFacts(t *testing.T) {
	c := activeCaller()
	c.Observed = map[string]uint64{"principal/credential/abc": 3, "principal/node/def": 0}
	if err := c.Validate(); err != nil {
		t.Fatalf("observed facts refused: %v", err)
	}
	if !reflect.DeepEqual(c.Identity(), activeCaller().Identity()) {
		t.Error("the persisted identity depends on the observed facts")
	}
	inactive := Caller{Actor: user("retired"), Reason: "binding_inactive", Observed: map[string]uint64{"principal/node/x": 2}}
	if err := inactive.Validate(); err != nil {
		t.Errorf("an inactive caller with observed facts: %v", err)
	}
	for _, bad := range []string{"", " principal/x", "principal/x\x00"} {
		c := activeCaller()
		c.Observed = map[string]uint64{bad: 1}
		if err := c.Validate(); err == nil {
			t.Errorf("observed fact %q accepted", bad)
		}
	}

	valid := Contributor{Identity: reviewerIdentity(), Active: true, ExpiresAt: at0().Add(time.Hour), Observed: map[string]uint64{"principal/node/def": 4}}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid contributor refused: %v", err)
	}
	lapsed := Contributor{Identity: reviewerIdentity(), Reason: "binding_inactive"}
	if err := lapsed.Validate(); err != nil {
		t.Errorf("an inactive contributor with a reason: %v", err)
	}
	for name, mutate := range map[string]func(*Contributor){
		"invalid identity":         func(c *Contributor) { c.Identity.CredentialGeneration = 0 },
		"active with a reason":     func(c *Contributor) { c.Reason = "binding_inactive" },
		"inactive without reason":  func(c *Contributor) { c.Active = false },
		"active without an end":    func(c *Contributor) { c.ExpiresAt = time.Time{} },
		"reason with control text": func(c *Contributor) { c.Active, c.Reason = false, "a\nb" },
		"observed non-key":         func(c *Contributor) { c.Observed = map[string]uint64{"": 1} },
	} {
		c := valid
		mutate(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPortsConsumerValidate(t *testing.T) {
	complete := ConsumerPorts{Storage: unusedStorage{}, Instances: unusedInstances{}, Principals: unusedPort{}, Policies: DeployReviewPolicies(),
		Clock: func() time.Time { return at0() }}
	if err := complete.Validate(); err != nil {
		t.Fatalf("complete consumer composition refused: %v", err)
	}
	for name, mutate := range map[string]func(*ConsumerPorts){
		"Storage":    func(p *ConsumerPorts) { p.Storage = nil },
		"Instances":  func(p *ConsumerPorts) { p.Instances = nil },
		"Principals": func(p *ConsumerPorts) { p.Principals = nil },
		"Policies":   func(p *ConsumerPorts) { p.Policies = nil },
		"Clock":      func(p *ConsumerPorts) { p.Clock = nil },
	} {
		p := complete
		mutate(&p)
		err := p.Validate()
		if !errors.Is(err, ErrNoPort) || !strings.HasSuffix(err.Error(), ": "+name) {
			t.Errorf("nil %s: %v", name, err)
		}
		if _, err := NewDecisionConsumer(p); !errors.Is(err, ErrNoPort) {
			t.Errorf("consumer built without %s: %v", name, err)
		}
	}
	typed := complete
	typed.Storage = (*CheckpointStorage)(nil)
	typed.Policies = (*StaticPolicies)(nil)
	var clock Clock
	typed.Clock = clock
	if err := typed.Validate(); !errors.Is(err, ErrNoPort) || !strings.HasSuffix(err.Error(), ": Storage, Policies, Clock") {
		t.Errorf("typed nil consumer ports: %v", err)
	}
	if err := (ConsumerPorts{}).Validate(); !errors.Is(err, ErrNoPort) || !strings.HasSuffix(err.Error(), ": Storage, Instances, Principals, Policies, Clock") {
		t.Errorf("empty consumer composition: %v", err)
	}
	if _, err := NewDecisionConsumer(complete); err != nil {
		t.Errorf("complete consumer composition: %v", err)
	}
}

func TestPortsPresenceReceipt(t *testing.T) {
	valid := *sampleObservation().Presence
	if err := valid.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*PresenceReceipt){
		"no user":          func(r *PresenceReceipt) { r.UserPresent = false },
		"no challenge key": func(r *PresenceReceipt) { r.ChallengeKey = "" },
		"control in key":   func(r *PresenceReceipt) { r.ChallengeKey = "presence/challenge/a\nb" },
		"binding digest":   func(r *PresenceReceipt) { r.BindingDigest = strings.ToUpper(r.BindingDigest) },
		"no verifier":      func(r *PresenceReceipt) { r.Verifier = "" },
		"never confirmed":  func(r *PresenceReceipt) { r.ConfirmedAt = time.Time{} },
		"never consumed":   func(r *PresenceReceipt) { r.ConsumedAt = time.Time{} },
		"consumed before":  func(r *PresenceReceipt) { r.ConsumedAt = r.ConfirmedAt.Add(-time.Nanosecond) },
	} {
		r := valid
		mutate(&r)
		if err := r.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// User verification is recorded, not required.
	unverified := valid
	unverified.UserVerified = false
	if err := unverified.Validate(); err != nil {
		t.Errorf("an unverified present user: %v", err)
	}
}

func TestPortsAuthorityDecision(t *testing.T) {
	gate := nodeRef("review-1")
	record := driver.LockKey{Kind: driver.LockRecord, Ref: &gate}
	acl := driver.LockKey{Kind: driver.LockReadFact, Fact: "acl/v1-attest"}
	valid := AuthorityDecision{Permit: true, Visible: true, Fence: []driver.LockKey{record, acl}, Chain: []string{"fixed:cp7"}}
	if err := valid.Validate(); err != nil {
		t.Fatal(err)
	}
	// A permit without visibility is a valid answer (a service attester the
	// read policy hides); the writer, not the port, decides what it means.
	if err := (AuthorityDecision{Permit: true}).Validate(); err != nil {
		t.Errorf("permit without visibility: %v", err)
	}
	for name, decision := range map[string]AuthorityDecision{
		"unsorted fence": {Fence: []driver.LockKey{acl, record}},
		"repeated fence": {Fence: []driver.LockKey{acl, acl}},
		"invalid fence":  {Fence: []driver.LockKey{{Kind: driver.LockReadFact}}},
		"empty chain":    {Chain: []string{""}},
		"control chain":  {Chain: []string{"a\nb"}},
	} {
		if err := decision.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPortsStaticPolicies(t *testing.T) {
	var policies Policies = DeployReviewPolicies()
	p, ok := policies.Policy(DeployReviewPolicy, deployReviewDigest)
	if !ok {
		t.Fatal("deploy_review is not resolvable by its sealed digest")
	}
	if digest, err := p.Digest(); err != nil || digest != deployReviewDigest {
		t.Errorf("resolved policy digest %s, %v", digest, err)
	}
	if _, ok := policies.Policy(DeployReviewPolicy, strings.Repeat("0", 64)); ok {
		t.Error("a policy resolved under another digest")
	}
	from, to, ok := policies.Transition(ReviewGateType, ActionAuthorizeRelease)
	if !ok || !reflect.DeepEqual(from, []string{StatusPending}) || to != StatusAccepted {
		t.Errorf("authorize_release = %v -> %s, %v", from, to, ok)
	}
	from, to, ok = policies.Transition(ReviewGateType, ActionRejectRelease)
	if !ok || !reflect.DeepEqual(from, []string{StatusPending}) || to != StatusDeclined {
		t.Errorf("reject_release = %v -> %s, %v", from, to, ok)
	}
}

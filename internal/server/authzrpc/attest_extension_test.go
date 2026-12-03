package authzrpc_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/memory"
)

// The gate.attest extension tests run the stock fixed composition on the
// in-process memory store with unit-test fakes for the ports the extension
// does not own (principals, presence, authority, fence, sealed instances).
// The policy, gate node and checkpoint-plane ports are the production
// values. Every request goes through the loopback HTTP JSON-RPC route.

const attestExtProject = "attest-ext"

func attestExtNode(id string) model.Ref { return model.RefByID(id, model.Natural64(0)) }

func attestExtKey(label string) string {
	sum := sha256.Sum256([]byte("attest-ext/" + label))
	return hex.EncodeToString(sum[:])
}

func attestExtCI() model.PrincipalRef { return model.PrincipalRef{Kind: "service", ID: "service:ci"} }

func attestExtSeeder() model.PrincipalRef {
	return model.PrincipalRef{Kind: "system", ID: "attest-ext-fixture"}
}

// attestExtFakes are the unit-test fakes. Each answers only from facts a
// case registers: an unregistered caller resolves inactive, an unlisted
// permit tuple is denied, every presence handle is unknown.
type attestExtFakes struct {
	mu      sync.Mutex
	callers map[string]gateattest.Caller
	permits map[[5]string]bool
	visible map[string]bool
	trace   []string
	binds   int
}

func newAttestExtFakes() *attestExtFakes {
	return &attestExtFakes{callers: map[string]gateattest.Caller{}, permits: map[[5]string]bool{}, visible: map[string]bool{}}
}

func (f *attestExtFakes) record(event string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.trace = append(f.trace, event)
}

func (f *attestExtFakes) events() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.trace...)
}

// ports is the AttestPortsFactory of the fakes: production policy, gate
// node and checkpoint storage over the live binding, fakes for the rest.
func (f *attestExtFakes) ports(b *authzrpc.HostBinding) (gateattest.Ports, error) {
	storage, err := gateattest.NewCheckpointStorage(b.Store)
	if err != nil {
		return gateattest.Ports{}, err
	}
	checkpoints, ok := b.Store.(driver.CheckpointStore)
	if !ok || b.Ontology == nil {
		return gateattest.Ports{}, driver.ErrUnsupported
	}
	f.mu.Lock()
	f.binds++
	f.mu.Unlock()
	return gateattest.Ports{
		Principals: attestExtPrincipals{f}, Presence: attestExtPresence{}, Authority: attestExtAuthority{f},
		Fence: attestExtFence{f}, Instances: attestExtInstances{checkpoints}, Policies: gateattest.DeployReviewPolicies(),
		GateNode: gateattest.RecordGateNode{SortKey: b.Ontology.ReadySortKey}, Storage: storage, Clock: time.Now,
	}, nil
}

type attestExtPrincipals struct{ f *attestExtFakes }

func (p attestExtPrincipals) Resolve(_ context.Context, by model.PrincipalRef, _ time.Time) (gateattest.Caller, error) {
	key, _ := gateattest.ActorKey(by)
	p.f.mu.Lock()
	c, ok := p.f.callers[key]
	p.f.mu.Unlock()
	if !ok {
		return gateattest.Caller{Actor: by, Reason: "unregistered"}, nil
	}
	c.Actor = by
	return c, nil
}

func (attestExtPrincipals) LockRequests(gateattest.Caller) ([]driver.LockRequest, error) {
	return nil, nil
}

func (attestExtPrincipals) Recheck(_ context.Context, _ driver.WriteTx, c gateattest.Caller, now time.Time) (gateattest.Caller, error) {
	if c.Active && !now.Before(c.ExpiresAt) {
		return gateattest.Caller{Actor: c.Actor, Reason: "expired"}, nil
	}
	return c, nil
}

func (p attestExtPrincipals) Contributor(_ context.Context, id gateattest.Identity, _ time.Time) (gateattest.Contributor, error) {
	key, _ := id.ActorKey()
	p.f.mu.Lock()
	_, ok := p.f.callers[key]
	p.f.mu.Unlock()
	if !ok {
		return gateattest.Contributor{Identity: id, Reason: "unregistered"}, nil
	}
	return gateattest.Contributor{Identity: id, Active: true, ExpiresAt: id.ExpiresAt}, nil
}

func (attestExtPrincipals) IdentityLockRequests(gateattest.Identity) ([]driver.LockRequest, error) {
	return nil, nil
}

func (attestExtPrincipals) Live(_ context.Context, _ driver.WriteTx, c gateattest.Contributor, now time.Time) (bool, error) {
	return c.Active && now.Before(c.ExpiresAt), nil
}

type attestExtPresence struct{}

func (attestExtPresence) Plan(context.Context, string, gateattest.PresenceRequest) (gateattest.PresencePlan, error) {
	return nil, &model.Error{Message: "human presence check required", NotRetryable: true,
		Data: model.ErrorData{Code: gateattest.CodeHumanPresenceRequired, Details: map[string]any{"class": "missing", "reason": "unit_test"}}}
}

func (attestExtPresence) Consume(context.Context, driver.WriteTx, gateattest.PresencePlan, time.Time) (gateattest.PresenceReceipt, error) {
	return gateattest.PresenceReceipt{}, errors.New("attest extension test: no presence plan exists")
}

type attestExtAuthority struct{ f *attestExtFakes }

func (a attestExtAuthority) Decide(_ context.Context, _ driver.Reader, by model.PrincipalRef, t gateattest.AttestTarget) (gateattest.AuthorityDecision, error) {
	key, _ := gateattest.ActorKey(by)
	a.f.mu.Lock()
	defer a.f.mu.Unlock()
	permit := a.f.permits[[5]string{key, t.GateType, t.Project, t.Statement, t.Issuer}]
	return gateattest.AuthorityDecision{Permit: permit, Visible: a.f.visible[key], Chain: []string{}}, nil
}

type attestExtFence struct{ f *attestExtFakes }

func (n attestExtFence) Begin(_ context.Context, intent gateattest.FenceIntent) (gateattest.FenceTicket, error) {
	n.f.record("begin " + intent.Method)
	return attestExtTicket(n), nil
}

type attestExtTicket struct{ f *attestExtFakes }

func (t attestExtTicket) Acquire(context.Context) error { t.f.record("acquire"); return nil }
func (t attestExtTicket) Committed()                    { t.f.record("committed") }
func (t attestExtTicket) Aborted()                      { t.f.record("aborted") }
func (t attestExtTicket) Indeterminate(string)          { t.f.record("indeterminate") }

// attestExtInstances reads sealed instances from the checkpoint plane under
// the ordinary track's gate/instance layout; rechecks guard the planned
// generation.
type attestExtInstances struct{ store driver.CheckpointStore }

func attestExtInstanceKey(gate model.Ref) string {
	return gateattest.KeyPrefix + "instance/" + gateattest.Frame(gate.ID, "0")
}

func attestExtSubjectKey(subject model.Ref) string {
	return gateattest.KeyPrefix + "subject/" + gateattest.Frame(subject.ID, "0")
}

func (s attestExtInstances) LockRequests(gate model.Ref) ([]driver.LockRequest, error) {
	request, err := gateattest.FactLock(attestExtInstanceKey(gate), driver.LockShare)
	return []driver.LockRequest{request}, err
}

func (s attestExtInstances) Instance(ctx context.Context, gate model.Ref) (gatestate.Instance, uint64, bool, error) {
	cp, err := s.store.LoadCheckpoint(ctx, attestExtInstanceKey(gate))
	if err != nil || cp.Generation == 0 {
		return gatestate.Instance{}, 0, false, err
	}
	var envelope struct {
		Kind     string          `json:"kind"`
		Instance json.RawMessage `json:"instance"`
	}
	if err := json.Unmarshal(cp.Payload, &envelope); err != nil || envelope.Kind != "gate.instance" {
		return gatestate.Instance{}, 0, false, errors.New("attest extension test: invalid sealed instance payload")
	}
	instance, err := gatestate.Decode(envelope.Instance)
	return instance, cp.Generation, err == nil, err
}

func (s attestExtInstances) Recheck(ctx context.Context, tx driver.WriteTx, gate model.Ref, generation uint64) error {
	guard, ok := tx.(driver.CheckpointGuardTx)
	if !ok {
		return driver.ErrUnsupported
	}
	return guard.ExpectCheckpoint(ctx, attestExtInstanceKey(gate), generation)
}

func (s attestExtInstances) ForSubject(context.Context, model.Ref, string) (gateattest.SubjectGate, bool, error) {
	return gateattest.SubjectGate{}, false, nil
}

func (s attestExtInstances) SubjectLockRequests(subject model.Ref) ([]driver.LockRequest, error) {
	request, err := gateattest.FactLock(attestExtSubjectKey(subject), driver.LockShare)
	return []driver.LockRequest{request}, err
}

func (s attestExtInstances) RecheckSubject(ctx context.Context, tx driver.WriteTx, subject model.Ref, generation uint64) error {
	guard, ok := tx.(driver.CheckpointGuardTx)
	if !ok {
		return driver.ErrUnsupported
	}
	return guard.ExpectCheckpoint(ctx, attestExtSubjectKey(subject), generation)
}

// attestExtOntology is the fixture ontology: the default catalog plus
// release (shipment) and review (assessment: pending, accepted, declined).
func attestExtOntology(t *testing.T) *service.Ontology {
	t.Helper()
	d := ontology.DefaultDocument()
	d.Statuses["staged"] = ontology.Status{Name: "Staged", Category: ontology.Active}
	d.Statuses["shipped"] = ontology.Status{Name: "Shipped", Category: ontology.Done, Outcome: ontology.Success}
	d.Statuses["pending"] = ontology.Status{Name: "Pending", Category: ontology.Active}
	d.Statuses["accepted"] = ontology.Status{Name: "Accepted", Category: ontology.Done, Outcome: ontology.Success}
	d.Statuses["declined"] = ontology.Status{Name: "Declined", Category: ontology.Completed, Outcome: ontology.Failure}
	d.Workflows["shipment"] = ontology.Workflow{
		Statuses: []string{"staged", "shipped"}, Initial: "staged",
		Slots:       map[ontology.Slot]string{ontology.Close: "shipped", ontology.Reopen: "staged"},
		Transitions: []ontology.Rule{{From: []string{"staged"}, To: "shipped", Guards: []ontology.Guard{{Kind: ontology.Permission}}}},
	}
	d.Workflows["assessment"] = ontology.Workflow{
		Statuses: []string{"pending", "accepted", "declined"}, Initial: "pending",
		Slots: map[ontology.Slot]string{ontology.Close: "accepted", ontology.Reopen: "pending", ontology.Fail: "declined"},
	}
	notReady, notReadyReview := false, false
	d.Types["release"] = ontology.Type{Name: "Release", Workflow: "shipment", ReadyEligible: &notReady, Fields: map[string]ontology.Field{
		"title": {Type: "string"}, "artifact_digest": {Type: "string", Required: true},
	}}
	d.Types["review"] = ontology.Type{Name: "Review", Workflow: "assessment", ReadyEligible: &notReadyReview, Fields: map[string]ontology.Field{
		"title": {Type: "string"},
	}}
	snapshot, problems := ontology.Compile(d, nil, nil)
	if len(problems) != 0 {
		t.Fatalf("fixture ontology does not compile: %+v", problems)
	}
	return service.NewOntology(snapshot.Effective)
}

// attestExtStore is one memory store with its lease, the fixture ontology
// and the host facts; compose binds a fresh composition over it.
type attestExtStore struct {
	ctx   context.Context
	store driver.Store
	lease driver.ActiveLease
	rules *service.Ontology
	ns    authz.Namespace
	keys  *authnapikey.Provider
}

func newAttestExtStore(t *testing.T) *attestExtStore {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	store := memory.New()
	t.Cleanup(func() { _ = store.Close() })
	lease, err := store.Lease(ctx, "attest-extension-test", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lease.Release(context.Background()) })
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return &attestExtStore{
		ctx: ctx, store: store, lease: lease, rules: attestExtOntology(t),
		ns:   authz.Namespace{StoreID: string(meta.StoreID), Incarnation: meta.Incarnation, InstallationID: "fixed", Authority: attestExtNode("authority")},
		keys: authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }}),
	}
}

func (s *attestExtStore) compose(extensions ...authzrpc.HostExtension) (*authzrpc.Composition, error) {
	return authzrpc.New(s.ctx, authzrpc.Config{
		Store: s.store, Lease: s.lease, Provider: s.keys, Namespace: s.ns, DefaultProject: attestExtProject,
		Facts: authzrpc.StaticFacts{Facts: authzfixed.Facts{Namespace: s.ns, Projects: []authzfixed.Project{
			{Ref: attestExtNode(attestExtProject), Name: attestExtProject, InstallationID: "fixed", Active: true}}}},
		Ontology: s.rules, Extensions: extensions,
	})
}

// seed creates release-1 and review-1 through a no-authorizer
// pipeline.Writer (fixture seeding) and seals review-1's deploy_review
// instance in the checkpoint plane. It returns the head after seeding.
func (s *attestExtStore) seed(t *testing.T) model.Revision {
	t.Helper()
	id := ""
	seeder := pipeline.New(s.store, s.lease, pipeline.WithOntology(s.rules), pipeline.WithIDGenerator(func() (string, error) { return id, nil }))
	var release model.Revision
	for _, bead := range []struct {
		id, typ string
		fields  map[string]any
	}{
		{"release-1", "release", map[string]any{"title": "Release 1", "artifact_digest": attestExtKey("artifact")}},
		{"review-1", "review", map[string]any{"title": "Review 1"}},
	} {
		id = bead.id
		commit, err := seeder.Apply(s.ctx, attestExtSeeder(),
			model.ChangeSet{Ops: []model.Op{{Kind: model.OpCreate, Create: &model.CreateOp{Type: bead.typ, Fields: bead.fields, Project: attestExtProject}}}},
			model.WriteMeta{Method: "bead.create", Project: attestExtProject, IdempotencyKey: attestExtKey("seed/" + bead.id)})
		if err != nil || len(commit.Results) != 1 || commit.Results[0].Ref.ID != bead.id {
			t.Fatalf("seed %s: %v %+v", bead.id, err, commit.Results)
		}
		if bead.id == "release-1" {
			release = commit.Revision
		}
	}
	digest, ok := gateattest.DeployReviewPolicies().Digest(gateattest.DeployReviewPolicy)
	if !ok {
		t.Fatal("deploy_review is not registered")
	}
	instance := gatestate.Instance{
		Gate: attestExtNode("review-1"), Subject: attestExtNode("release-1"), Action: "deploy", Policy: gateattest.DeployReviewPolicy,
		PolicyDigest: digest, Epoch: 1, WorkloadCommitment: attestExtKey("workload/release-1"),
		Duties:           []gatestate.Duty{{Name: gateattest.DutySubjectAuthor, Actor: model.PrincipalRef{Kind: "user", ID: "user:author"}}},
		CreationRevision: release,
	}
	body, err := gatestate.CanonicalBytes(instance)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]json.RawMessage{"kind": json.RawMessage(`"gate.instance"`), "instance": body})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.(driver.CheckpointStore).SaveCheckpoint(s.ctx, s.lease, attestExtInstanceKey(instance.Gate), 0, payload); err != nil {
		t.Fatalf("seal review-1: %v", err)
	}
	return s.head(t)
}

func (s *attestExtStore) head(t *testing.T) model.Revision {
	t.Helper()
	meta, err := s.store.Meta(s.ctx)
	if err != nil {
		t.Fatal(err)
	}
	return meta.Head
}

// attestExtImage is the part of the store a gate.attest call can change:
// the head, the epoch's tally generation and the caller's receipt.
type attestExtImage struct {
	Head    string
	Tally   uint64
	Receipt bool
}

func (s *attestExtStore) image(t *testing.T, by model.PrincipalRef, key string) attestExtImage {
	t.Helper()
	meta, err := s.store.Meta(s.ctx)
	if err != nil {
		t.Fatal(err)
	}
	tallyKey, err := gateattest.TallyKey(attestExtNode("review-1"), 1)
	if err != nil {
		t.Fatal(err)
	}
	cp, err := s.store.(driver.CheckpointStore).LoadCheckpoint(s.ctx, tallyKey)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := s.store.Read(s.ctx, driver.View{Incarnation: meta.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	principalKey, err := driver.PrincipalKey(by)
	if err != nil {
		t.Fatal(err)
	}
	prior, err := reader.IdempotencyByKey(s.ctx, principalKey, "", gateattest.Method, key)
	if err != nil {
		t.Fatal(err)
	}
	return attestExtImage{Head: meta.Head.String(), Tally: cp.Generation, Receipt: prior != nil}
}

// attestExtReply is one exchange on the public route.
type attestExtReply struct {
	Status   int
	Response []byte
	Result   json.RawMessage
	Code     string
	Details  map[string]any
	Replayed bool
}

func attestExtCall(t *testing.T, server *httptest.Server, authorization string, request []byte) attestExtReply {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, server.URL+httpjson.Path, bytes.NewReader(request))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Plug-RPC", "1")
	req.Header.Set("Content-Type", "application/json")
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	res, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	response, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	var envelope struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Data struct {
				Code    string         `json:"code"`
				Details map[string]any `json:"details"`
			} `json:"data"`
		} `json:"error"`
		Meta *struct {
			Replayed bool `json:"replayed"`
		} `json:"_meta"`
	}
	if err := json.Unmarshal(response, &envelope); err != nil {
		t.Fatalf("response is not JSON: %q", response)
	}
	reply := attestExtReply{Status: res.StatusCode, Response: response, Result: envelope.Result, Replayed: envelope.Meta != nil && envelope.Meta.Replayed}
	if envelope.Error != nil {
		reply.Code, reply.Details = envelope.Error.Data.Code, envelope.Error.Data.Details
	}
	return reply
}

func attestExtRequest(id int, params string) []byte {
	return []byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"gate.attest","params":%s}`, id, params))
}

// attestExtHost is one bound composition with the extension and its fakes.
type attestExtHost struct {
	*attestExtStore
	fakes  *attestExtFakes
	ext    *authzrpc.AttestExtension
	server *httptest.Server
	seeded model.Revision
	bearer string
}

// newAttestExtHost composes the fixed host with the extension, seeds the
// review gate, registers service:ci as an active build_issuer ci_verifier
// of the release team with an explicit ci_pass permit tuple, and issues its
// API key.
func newAttestExtHost(t *testing.T) *attestExtHost {
	t.Helper()
	s := newAttestExtStore(t)
	fakes := newAttestExtFakes()
	ext, err := authzrpc.NewAttestExtension(fakes.ports)
	if err != nil {
		t.Fatal(err)
	}
	comp, err := s.compose(ext)
	if err != nil {
		t.Fatalf("compose the fixed host with gate.attest: %v", err)
	}
	h := &attestExtHost{attestExtStore: s, fakes: fakes, ext: ext, server: httptest.NewServer(comp.Handler)}
	t.Cleanup(h.server.Close)
	h.seeded = s.seed(t)
	ci := attestExtCI()
	key, _ := gateattest.ActorKey(ci)
	fakes.callers[key] = gateattest.Caller{
		Installation: gateattest.InstallationProduction, Issuer: gateattest.IssuerBuild, Subject: "ci-subject", Kind: ci.Kind,
		Principal: attestExtNode("principal-ci"), PrincipalType: gateattest.PrincipalTypeCIVerifier, CredentialID: "credential-ci",
		CredentialGeneration: 1, BindingGeneration: 1, IssuerGeneration: 1, NodeGeneration: 1,
		ExpiresAt: time.Now().Add(time.Hour), MemberOf: []model.Ref{attestExtNode(gateattest.ReleaseTeamID)}, Active: true,
	}
	fakes.permits[[5]string{key, gateattest.ReviewGateType, attestExtProject, gateattest.StatementCIPass, gateattest.IssuerBuild}] = true
	issued, err := s.keys.Issue(ci, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	h.bearer = "Bearer " + issued.Token
	return h
}

func attestExtCIPass(key string) string {
	return `{"ref":{"id":"review-1"},"epoch":1,"statement":"ci_pass","_meta":{"idempotencyKey":"` + key + `"}}`
}

func TestAttestExtensionNilFactory(t *testing.T) {
	if ext, err := authzrpc.NewAttestExtension(nil); err == nil || ext != nil {
		t.Fatalf("a nil ports factory was accepted: %v %v", ext, err)
	}
	var unbuilt *authzrpc.AttestExtension
	if err := unbuilt.BindHost(context.Background(), &authzrpc.HostBinding{}); err == nil {
		t.Fatal("a nil extension bound a host")
	}
	if unbuilt.Writer() != nil {
		t.Fatal("a nil extension exposes a writer")
	}
	if err := (&authzrpc.AttestExtension{}).BindHost(context.Background(), &authzrpc.HostBinding{}); err == nil {
		t.Fatal("a zero extension without a factory bound a host")
	}
	called := false
	ext, err := authzrpc.NewAttestExtension(func(*authzrpc.HostBinding) (gateattest.Ports, error) {
		called = true
		return gateattest.Ports{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ext.BindHost(context.Background(), nil); err == nil || called || ext.Writer() != nil {
		t.Fatalf("a nil host binding was accepted (factory called %t): %v", called, err)
	}
}

func TestAttestExtensionFactoryRefusals(t *testing.T) {
	s := newAttestExtStore(t)
	refused := errors.New("attest extension test: factory refused")
	failing, err := authzrpc.NewAttestExtension(func(*authzrpc.HostBinding) (gateattest.Ports, error) { return gateattest.Ports{}, refused })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.compose(failing); !errors.Is(err, refused) {
		t.Fatalf("a factory error did not fail host construction: %v", err)
	}
	if failing.Writer() != nil {
		t.Fatal("a failed bind exposes a writer")
	}
	if _, err := s.compose(failing); err == nil || !strings.Contains(err.Error(), "binds exactly one host") {
		t.Fatalf("a failed extension bound a second host: %v", err)
	}
	incomplete, err := authzrpc.NewAttestExtension(func(b *authzrpc.HostBinding) (gateattest.Ports, error) {
		storage, err := gateattest.NewCheckpointStorage(b.Store)
		return gateattest.Ports{Storage: storage, Policies: gateattest.DeployReviewPolicies(), Clock: time.Now}, err
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.compose(incomplete); !errors.Is(err, gateattest.ErrNoPort) || incomplete.Writer() != nil {
		t.Fatalf("an incomplete port composition was accepted: %v", err)
	}
}

func TestAttestExtensionRegistration(t *testing.T) {
	s := newAttestExtStore(t)
	// Without the extension the stock host binds no gate.attest handler.
	stock, err := s.compose()
	if err != nil {
		t.Fatal(err)
	}
	stockServer := httptest.NewServer(stock.Handler)
	defer stockServer.Close()
	issued, err := s.keys.Issue(attestExtCI(), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if got := attestExtCall(t, stockServer, "Bearer "+issued.Token, attestExtRequest(1, attestExtCIPass(attestExtKey("stock")))); got.Code != "method_not_found" {
		t.Fatalf("the stock host answered gate.attest without the extension: %s", got.Response)
	}

	fakes := newAttestExtFakes()
	ext, err := authzrpc.NewAttestExtension(fakes.ports)
	if err != nil {
		t.Fatal(err)
	}
	if ext.Writer() != nil {
		t.Fatal("an unbound extension exposes a writer")
	}
	comp, err := s.compose(ext)
	if err != nil {
		t.Fatalf("compose with gate.attest: %v", err)
	}
	if ext.Writer() == nil || fakes.binds != 1 {
		t.Fatalf("BindHost did not construct the writer once (binds %d)", fakes.binds)
	}
	if _, err := s.compose(ext); err == nil || !strings.Contains(err.Error(), "binds exactly one host") || fakes.binds != 1 {
		t.Fatalf("one extension bound a second host: %v (binds %d)", err, fakes.binds)
	}
	server := httptest.NewServer(comp.Handler)
	defer server.Close()
	// The bound route reaches the writer: an unregistered caller is refused
	// by the writer, not by the dispatcher.
	got := attestExtCall(t, server, "Bearer "+issued.Token, attestExtRequest(2, attestExtCIPass(attestExtKey("registered"))))
	if got.Code != string(gateattest.CodeForbidden) || got.Details["reason"] != "ineligible" || got.Details["class"] != "inactive" {
		t.Fatalf("the registered route did not reach the writer: %s", got.Response)
	}
}

func TestAttestExtensionClosedParams(t *testing.T) {
	h := newAttestExtHost(t)
	digest := strings.Repeat("ab", 32)
	evidence := make([]string, 17)
	for i := range evidence {
		evidence[i] = fmt.Sprintf(`{"kind":"k%02d","digest":"%s"}`, i, digest)
	}
	for i, tc := range []struct {
		name, params, code string
	}{
		{"unknown-member", `{"ref":{"id":"review-1"},"epoch":1,"statement":"ci_pass","actor":"user:user:reviewer","_meta":{"idempotencyKey":"%s"}}`, "invalid_params"},
		{"missing-ref", `{"epoch":1,"statement":"ci_pass","_meta":{"idempotencyKey":"%s"}}`, "invalid_params"},
		{"missing-epoch", `{"ref":{"id":"review-1"},"statement":"ci_pass","_meta":{"idempotencyKey":"%s"}}`, "invalid_params"},
		{"missing-statement", `{"ref":{"id":"review-1"},"epoch":1,"_meta":{"idempotencyKey":"%s"}}`, "invalid_params"},
		{"epoch-zero", `{"ref":{"id":"review-1"},"epoch":0,"statement":"ci_pass","_meta":{"idempotencyKey":"%s"}}`, "invalid_params"},
		{"epoch-string", `{"ref":{"id":"review-1"},"epoch":"1","statement":"ci_pass","_meta":{"idempotencyKey":"%s"}}`, "invalid_params"},
		{"epoch-fraction", `{"ref":{"id":"review-1"},"epoch":1.5,"statement":"ci_pass","_meta":{"idempotencyKey":"%s"}}`, "invalid_params"},
		{"epoch-noncanonical", `{"ref":{"id":"review-1"},"epoch":1.0,"statement":"ci_pass","_meta":{"idempotencyKey":"%s"}}`, "invalid_params"},
		{"statement-empty", `{"ref":{"id":"review-1"},"epoch":1,"statement":"","_meta":{"idempotencyKey":"%s"}}`, "invalid_params"},
		{"statement-long", `{"ref":{"id":"review-1"},"epoch":1,"statement":"` + strings.Repeat("s", 129) + `","_meta":{"idempotencyKey":"%s"}}`, "invalid_params"},
		{"evidence-digest", `{"ref":{"id":"review-1"},"epoch":1,"statement":"ci_pass","evidence":[{"kind":"build_log","digest":"ABC"}],"_meta":{"idempotencyKey":"%s"}}`, "invalid_params"},
		{"evidence-member", `{"ref":{"id":"review-1"},"epoch":1,"statement":"ci_pass","evidence":[{"kind":"build_log","digest":"` + digest + `","bytes":"x"}],"_meta":{"idempotencyKey":"%s"}}`, "invalid_params"},
		{"evidence-count", `{"ref":{"id":"review-1"},"epoch":1,"statement":"ci_pass","evidence":[` + strings.Join(evidence, ",") + `],"_meta":{"idempotencyKey":"%s"}}`, "invalid_params"},
		{"evidence-undeclared", `{"ref":{"id":"review-1"},"epoch":1,"statement":"ci_pass","evidence":[{"kind":"build_log","digest":"` + digest + `"}],"_meta":{"idempotencyKey":"%s"}}`, "invalid_params"},
		{"presence-mode", `{"ref":{"id":"review-1"},"epoch":1,"statement":"ci_pass","humanPresence":{"mode":"password","challengeId":"c1"},"_meta":{"idempotencyKey":"%s"}}`, "invalid_params"},
		{"presence-member", `{"ref":{"id":"review-1"},"epoch":1,"statement":"ci_pass","humanPresence":{"mode":"verified_operation","challengeId":"c1","assertion":"x"},"_meta":{"idempotencyKey":"%s"}}`, "invalid_params"},
		{"presence-handle", `{"ref":{"id":"review-1"},"epoch":1,"statement":"ci_pass","humanPresence":{"mode":"verified_operation"},"_meta":{"idempotencyKey":"%s"}}`, "invalid_params"},
		{"presence-superfluous", `{"ref":{"id":"review-1"},"epoch":1,"statement":"ci_pass","humanPresence":{"mode":"verified_operation","challengeId":"c1"},"_meta":{"idempotencyKey":"%s"}}`, "invalid_params"},
		{"ref-key-arm", `{"ref":{"key":"review-1"},"epoch":1,"statement":"ci_pass","_meta":{"idempotencyKey":"%s"}}`, "invalid_params"},
		{"ref-branch", `{"ref":{"id":"review-1","branch":1},"epoch":1,"statement":"ci_pass","_meta":{"idempotencyKey":"%s"}}`, "invalid_params"},
		{"dry-run", `{"ref":{"id":"review-1"},"epoch":1,"statement":"ci_pass","_meta":{"idempotencyKey":"%s","dryRun":true}}`, "invalid_params"},
		{"meta-member", `{"ref":{"id":"review-1"},"epoch":1,"statement":"ci_pass","_meta":{"idempotencyKey":"%s","actor":"user:user:reviewer"}}`, "invalid_params"},
		{"duplicate-member", `{"ref":{"id":"review-1"},"epoch":1,"epoch":1,"statement":"ci_pass","_meta":{"idempotencyKey":"%s"}}`, "invalid_request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := attestExtKey("closed/" + tc.name)
			before := h.image(t, attestExtCI(), key)
			got := attestExtCall(t, h.server, h.bearer, attestExtRequest(100+i, fmt.Sprintf(tc.params, key)))
			if got.Code != tc.code || len(got.Result) != 0 {
				t.Fatalf("want %s, got %s", tc.code, got.Response)
			}
			if after := h.image(t, attestExtCI(), key); after != before {
				t.Fatalf("a refusal wrote: %+v -> %+v", before, after)
			}
		})
	}
	// Without an idempotency key the dispatcher refuses the write.
	before := h.image(t, attestExtCI(), attestExtKey("closed/keyless"))
	if got := attestExtCall(t, h.server, h.bearer, attestExtRequest(200, `{"ref":{"id":"review-1"},"epoch":1,"statement":"ci_pass"}`)); got.Code != "invalid_params" {
		t.Fatalf("a keyless write was admitted: %s", got.Response)
	}
	if after := h.image(t, attestExtCI(), attestExtKey("closed/keyless")); after != before {
		t.Fatalf("a keyless refusal wrote: %+v -> %+v", before, after)
	}
	if events := h.fakes.events(); len(events) != 0 {
		t.Fatalf("a refused request reached the fence: %v", events)
	}
}

func TestAttestExtensionUnauthenticated(t *testing.T) {
	h := newAttestExtHost(t)
	key := attestExtKey("unauthenticated")
	before := h.image(t, attestExtCI(), key)
	for i, authorization := range []string{"", "Bearer not-an-issued-key", "Basic c2VydmljZTpjaQ=="} {
		got := attestExtCall(t, h.server, authorization, attestExtRequest(300+i, attestExtCIPass(key)))
		if got.Code != "unauthenticated" || len(got.Result) != 0 || got.Status != http.StatusOK && got.Status != http.StatusUnauthorized {
			t.Fatalf("authorization %d: want unauthenticated, got HTTP %d %s", i, got.Status, got.Response)
		}
	}
	if after := h.image(t, attestExtCI(), key); after != before {
		t.Fatalf("an unauthenticated request wrote: %+v -> %+v", before, after)
	}
	if events := h.fakes.events(); len(events) != 0 {
		t.Fatalf("an unauthenticated request reached the fence: %v", events)
	}
}

func TestAttestExtensionPendingAttestation(t *testing.T) {
	h := newAttestExtHost(t)
	key := attestExtKey("pending/ci_pass")
	before := h.image(t, attestExtCI(), key)
	if before.Tally != 0 || before.Receipt || before.Head != h.seeded.String() {
		t.Fatalf("unexpected seeded image %+v (seeded head %s)", before, h.seeded)
	}
	request := attestExtRequest(400, attestExtCIPass(key))
	first := attestExtCall(t, h.server, h.bearer, request)
	if first.Status != http.StatusOK || first.Code != "" || len(first.Result) == 0 || first.Replayed {
		t.Fatalf("pending ci_pass: %s", first.Response)
	}
	result, err := gateattest.DecodeResult(first.Result)
	if err != nil {
		t.Fatalf("the result is not a gate.attest result: %v (%s)", err, first.Result)
	}
	observationKey, err := gateattest.ObservationKey(attestExtNode("review-1"), 1, "service:service:ci", gateattest.StatementCIPass)
	if err != nil {
		t.Fatal(err)
	}
	if result.Gate.ID != "review-1" || result.Epoch != 1 || result.Status != gateattest.StatusPending || result.Revision.String() != h.seeded.String() ||
		result.Decision != nil || result.Observation.Statement != gateattest.StatementCIPass || result.Observation.Key != observationKey ||
		result.Observation.Presence || len(result.Observation.Leaves) != 1 || result.Observation.Leaves[0] != gateattest.LeafVerification {
		t.Fatalf("unexpected pending result %s", first.Result)
	}
	after := h.image(t, attestExtCI(), key)
	if after.Head != before.Head || after.Tally != 1 || !after.Receipt {
		t.Fatalf("a pending observation must keep the head and record the tally and receipt: %+v -> %+v", before, after)
	}
	cp, err := h.store.(driver.CheckpointStore).LoadCheckpoint(h.ctx, observationKey)
	if err != nil {
		t.Fatal(err)
	}
	observation, err := gateattest.DecodeObservation(cp.Payload)
	if err != nil || cp.Generation != 1 || observation.ActorKey != "service:service:ci" || observation.Receipt.IdempotencyKey != key {
		t.Fatalf("observation readback: generation %d %+v %v", cp.Generation, observation, err)
	}
	if events := h.fakes.events(); len(events) == 0 || events[0] != "begin "+gateattest.Method || strings.Count(strings.Join(events, ","), "begin") != 1 {
		t.Fatalf("the commit did not run behind exactly one fence admission: %v", events)
	}

	// The same request replays the receipt's exact bytes and writes nothing.
	replay := attestExtCall(t, h.server, h.bearer, attestExtRequest(400, attestExtCIPass(key)))
	want := []byte(`{"jsonrpc":"2.0","id":400,"result":` + string(first.Result) + `,"_meta":{"replayed":true}}`)
	if !replay.Replayed || !bytes.Equal(replay.Result, first.Result) || !bytes.Equal(replay.Response, want) {
		t.Fatalf("replay is not byte-identical:\n first %s\nreplay %s", first.Response, replay.Response)
	}
	if again := h.image(t, attestExtCI(), key); again != after {
		t.Fatalf("a replay wrote: %+v -> %+v", after, again)
	}
	if events := h.fakes.events(); strings.Count(strings.Join(events, ","), "begin") != 1 {
		t.Fatalf("a replay reached the fence: %v", events)
	}
	// A changed request under the same key is refused and writes nothing.
	changed := attestExtCall(t, h.server, h.bearer, attestExtRequest(401,
		`{"ref":{"id":"review-1"},"epoch":1,"statement":"ci_fail","_meta":{"idempotencyKey":"`+key+`"}}`))
	if changed.Code != string(gateattest.CodeIdempotencyKeyReused) {
		t.Fatalf("a changed request under the same key was not refused: %s", changed.Response)
	}
	if again := h.image(t, attestExtCI(), key); again != after {
		t.Fatalf("a changed request wrote: %+v -> %+v", after, again)
	}
}
